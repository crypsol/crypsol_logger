//! HTTP push backend (Grafana Loki, Elasticsearch/OpenSearch, any JSON endpoint).
//!
//! Runs on its own thread with a single-threaded Tokio runtime, so a slow or unreachable
//! endpoint never touches the application's runtime or the file/console writer. Batches are
//! sent one at a time with bounded retries; what cannot be delivered is counted as failed.

use std::collections::HashMap;
use std::env;
use std::sync::mpsc as std_mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::config::{group, number};
use crate::pipeline::mark_logger_thread;

/// A single log entry queued for HTTP push.
pub struct HttpLogItem {
    pub level: String,
    pub message: String,
    pub stream: String,
    pub timestamp_ns: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Loki,
    Json,
    Ndjson,
    ElasticBulk,
}

struct Config {
    endpoint: String,
    format: Format,
    batch_size: usize,
    batch_interval: Duration,
    labels: Vec<(String, String)>,
    job: String,
    auth: Option<String>,
}

impl Config {
    fn from_env() -> Self {
        let format = match env::var("LOG_HTTP_FORMAT")
            .unwrap_or_default()
            .to_lowercase()
            .as_str()
        {
            "json" => Format::Json,
            "ndjson" => Format::Ndjson,
            "es_bulk" | "elasticsearch" => Format::ElasticBulk,
            _ => Format::Loki,
        };
        let labels = env::var("LOG_HTTP_LABELS")
            .unwrap_or_default()
            .split(',')
            .filter_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                let key = key.trim();
                (!key.is_empty()).then(|| (key.to_owned(), value.trim().to_owned()))
            })
            .collect();
        let auth = match (
            env::var("LOG_HTTP_AUTH_USER"),
            env::var("LOG_HTTP_AUTH_TOKEN"),
        ) {
            (Ok(user), Ok(token)) if !user.is_empty() && !token.is_empty() => {
                use base64::Engine;
                Some(format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{token}"))
                ))
            }
            _ => None,
        };
        Self {
            endpoint: env::var("LOG_HTTP_ENDPOINT")
                .unwrap_or_else(|_| "http://localhost:3100/loki/api/v1/push".into()),
            format,
            batch_size: usize::try_from(number("LOG_HTTP_BATCH_SIZE", 256))
                .unwrap_or(256)
                .max(1),
            batch_interval: Duration::from_millis(
                number(
                    "LOG_HTTP_BATCH_INTERVAL_MS",
                    number("LOG_HTTP_TIMEOUT_SECS", 1) * 1000,
                )
                .max(10),
            ),
            labels,
            job: group(),
            auth,
        }
    }

    fn sends_credentials_in_clear(&self) -> bool {
        let plain = self.endpoint.starts_with("http://");
        let local = ["http://localhost", "http://127.0.0.1", "http://[::1]"]
            .iter()
            .any(|p| self.endpoint.starts_with(p));
        self.auth.is_some() && plain && !local
    }
}

pub struct Exporter {
    items: mpsc::Sender<HttpLogItem>,
    done: std_mpsc::Receiver<u64>,
    thread: JoinHandle<()>,
}

impl Exporter {
    pub fn start(capacity: usize) -> std::io::Result<Self> {
        let config = Config::from_env();
        if config.sends_credentials_in_clear() {
            eprintln!(
                "crypsol_logger: LOG_HTTP_AUTH_* is sent over plain http to a non-local endpoint; use https"
            );
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .pool_max_idle_per_host(2)
            .build()
            .map_err(std::io::Error::other)?;
        let (items, rx) = mpsc::channel(capacity);
        let (done_tx, done) = std_mpsc::sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("crypsol-logger-http".into())
            .spawn(move || {
                mark_logger_thread();
                let failed = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime.block_on(run(rx, client, config)),
                    Err(e) => {
                        eprintln!("crypsol_logger: cannot start HTTP exporter runtime: {e}");
                        0
                    }
                };
                let _ = done_tx.send(failed);
            })?;
        Ok(Self {
            items,
            done,
            thread,
        })
    }

    /// Hands an item to the exporter. False if its queue is full.
    pub fn send(&self, item: HttpLogItem) -> bool {
        self.items.try_send(item).is_ok()
    }

    /// Closes the queue, lets the exporter flush, and returns how many items failed.
    pub fn shutdown(self, deadline: Instant) -> u64 {
        drop(self.items);
        let remaining = deadline.saturating_duration_since(Instant::now());
        match self.done.recv_timeout(remaining) {
            Ok(failed) => {
                let _ = self.thread.join();
                failed
            }
            Err(_) => {
                eprintln!(
                    "crypsol_logger: HTTP exporter did not finish before the shutdown deadline"
                );
                0
            }
        }
    }
}

async fn run(mut rx: mpsc::Receiver<HttpLogItem>, client: reqwest::Client, config: Config) -> u64 {
    let mut batch = Vec::with_capacity(config.batch_size);
    let mut failed = 0u64;
    let mut ticker = tokio::time::interval(config.batch_interval);
    loop {
        tokio::select! {
            item = rx.recv() => match item {
                Some(item) => {
                    batch.push(item);
                    if batch.len() >= config.batch_size {
                        failed += push(&client, &config, std::mem::take(&mut batch)).await;
                    }
                }
                None => break,
            },
            _ = ticker.tick() => {
                if !batch.is_empty() {
                    failed += push(&client, &config, std::mem::take(&mut batch)).await;
                }
            }
        }
    }
    if !batch.is_empty() {
        failed += push(&client, &config, batch).await;
    }
    failed
}

/// Sends one batch with up to three attempts. Returns the number of items that failed.
async fn push(client: &reqwest::Client, config: &Config, items: Vec<HttpLogItem>) -> u64 {
    let (body, content_type) = match config.format {
        Format::Loki => (format_loki(&items, config), "application/json"),
        Format::Json => (format_json(&items, config), "application/json"),
        Format::Ndjson => (format_ndjson(&items, config, false), "application/x-ndjson"),
        Format::ElasticBulk => (format_ndjson(&items, config, true), "application/x-ndjson"),
    };
    let mut delay = Duration::from_millis(200);
    for attempt in 1..=3 {
        let mut request = client
            .post(&config.endpoint)
            .header("Content-Type", content_type)
            .body(body.clone());
        if let Some(auth) = &config.auth {
            request = request.header("Authorization", auth);
        }
        let retryable = match request.send().await {
            Ok(response) if response.status().is_success() => return 0,
            Ok(response) => {
                let status = response.status();
                // Only the status is reported: response bodies can echo credentials or URLs.
                eprintln!("crypsol_logger: HTTP log push returned {status} (attempt {attempt})");
                status.is_server_error() || status.as_u16() == 429
            }
            Err(e) => {
                eprintln!(
                    "crypsol_logger: HTTP log push failed (attempt {attempt}): {}",
                    e.without_url()
                );
                true
            }
        };
        if !retryable || attempt == 3 {
            break;
        }
        tokio::time::sleep(delay).await;
        delay *= 4;
    }
    items.len() as u64
}

fn common_fields(item: &HttpLogItem, config: &Config) -> serde_json::Map<String, Value> {
    let mut obj = serde_json::Map::new();
    obj.insert(
        "timestamp".into(),
        Value::String(item.timestamp_ns.to_string()),
    );
    obj.insert("level".into(), Value::String(item.level.clone()));
    obj.insert("stream".into(), Value::String(item.stream.clone()));
    obj.insert("message".into(), Value::String(item.message.clone()));
    obj.insert("job".into(), Value::String(config.job.clone()));
    for (k, v) in &config.labels {
        obj.insert(k.clone(), Value::String(v.clone()));
    }
    obj
}

/// Grafana Loki push format. Entries of each stream are sorted by timestamp, which Loki
/// requires; lines from concurrent callers can be enqueued slightly out of time order.
fn format_loki(items: &[HttpLogItem], config: &Config) -> String {
    let mut groups: HashMap<(&str, &str), Vec<&HttpLogItem>> = HashMap::new();
    for item in items {
        groups
            .entry((item.level.as_str(), item.stream.as_str()))
            .or_default()
            .push(item);
    }
    let streams: Vec<Value> = groups
        .into_iter()
        .map(|((level, stream), mut entries)| {
            entries.sort_by_key(|e| e.timestamp_ns);
            let mut labels = serde_json::Map::new();
            labels.insert("job".into(), Value::String(config.job.clone()));
            labels.insert("level".into(), Value::String(level.to_owned()));
            labels.insert("stream".into(), Value::String(stream.to_owned()));
            for (k, v) in &config.labels {
                labels.insert(k.clone(), Value::String(v.clone()));
            }
            let values: Vec<Value> = entries
                .iter()
                .map(|e| json!([e.timestamp_ns.to_string(), &e.message]))
                .collect();
            json!({ "stream": Value::Object(labels), "values": values })
        })
        .collect();
    json!({ "streams": streams }).to_string()
}

fn format_json(items: &[HttpLogItem], config: &Config) -> String {
    Value::Array(
        items
            .iter()
            .map(|item| Value::Object(common_fields(item, config)))
            .collect(),
    )
    .to_string()
}

/// Newline-delimited JSON. With `bulk`, every document is preceded by the `{"index":{}}`
/// action line that the Elasticsearch/OpenSearch `_bulk` API requires.
fn format_ndjson(items: &[HttpLogItem], config: &Config, bulk: bool) -> String {
    let mut out = String::new();
    for item in items {
        if bulk {
            out.push_str("{\"index\":{}}\n");
        }
        out.push_str(&Value::Object(common_fields(item, config)).to_string());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(format: Format) -> Config {
        Config {
            endpoint: "https://logs.example".into(),
            format,
            batch_size: 10,
            batch_interval: Duration::from_secs(1),
            labels: vec![("env".into(), "test".into())],
            job: "svc".into(),
            auth: None,
        }
    }

    fn item(ts: i64, msg: &str) -> HttpLogItem {
        HttpLogItem {
            level: "info".into(),
            message: msg.into(),
            stream: "Informational_Responses".into(),
            timestamp_ns: ts,
        }
    }

    #[test]
    fn loki_values_are_time_ordered() {
        let body: Value = serde_json::from_str(&format_loki(
            &[item(30, "c"), item(10, "a"), item(20, "b")],
            &config(Format::Loki),
        ))
        .expect("json");
        let values = &body["streams"][0]["values"];
        assert_eq!(values[0][1], "a");
        assert_eq!(values[2][1], "c");
        assert_eq!(body["streams"][0]["stream"]["env"], "test");
    }

    #[test]
    fn elastic_bulk_has_action_lines() {
        let out = format_ndjson(
            &[item(1, "a"), item(2, "b")],
            &config(Format::ElasticBulk),
            true,
        );
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], "{\"index\":{}}");
        assert!(lines[1].contains("\"message\":\"a\""));
        assert_eq!(
            format_ndjson(&[item(1, "a")], &config(Format::Ndjson), false)
                .lines()
                .count(),
            1
        );
    }

    #[test]
    fn detects_credentials_over_plain_http() {
        let mut c = config(Format::Loki);
        c.auth = Some("Basic x".into());
        c.endpoint = "http://loki.internal:3100".into();
        assert!(c.sends_credentials_in_clear());
        c.endpoint = "http://localhost:3100".into();
        assert!(!c.sends_credentials_in_clear());
        c.endpoint = "https://loki.internal".into();
        assert!(!c.sends_credentials_in_clear());
    }
}
