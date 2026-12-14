//! HTTP push backend (Grafana Loki, Elasticsearch/OpenSearch, any JSON endpoint).
//!
//! Runs on its own thread with a single-threaded Tokio runtime, so a slow or unreachable
//! endpoint never touches the application's runtime or the file/console writer. Batches are
//! sent one at a time with bounded retries; every batch is reported to the pipeline as
//! delivered or failed.

use std::collections::HashMap;
use std::env;
use std::net::IpAddr;
use std::sync::mpsc as std_mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bytes::Bytes;
use reqwest::Url;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::config::{flag, group, number};
use crate::pipeline::{mark_logger_thread, record_export};

/// A single log entry queued for HTTP push.
pub struct HttpLogItem {
    pub level: String,
    pub message: String,
    pub stream: String,
    pub timestamp_ns: i64,
    /// False for the logger's own reports, which are not part of `LogStats`.
    pub counted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Loki,
    Json,
    Ndjson,
    ElasticBulk,
}

struct Config {
    endpoint: Url,
    format: Format,
    batch_size: usize,
    batch_interval: Duration,
    labels: Vec<(String, String)>,
    job: String,
    auth: Option<String>,
}

impl Config {
    fn from_env() -> std::io::Result<Self> {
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
        let endpoint = env::var("LOG_HTTP_ENDPOINT")
            .unwrap_or_else(|_| "http://localhost:3100/loki/api/v1/push".into());
        let endpoint = Url::parse(&endpoint).map_err(|e| {
            std::io::Error::other(format!("LOG_HTTP_ENDPOINT is not a valid URL: {e}"))
        })?;
        Ok(Self {
            endpoint,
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
        })
    }

    fn sends_credentials_in_clear(&self) -> bool {
        self.auth.is_some() && self.endpoint.scheme() == "http" && !is_loopback(&self.endpoint)
    }
}

/// Only these hosts never leave the machine, so plain http cannot expose credentials there.
fn is_loopback(url: &Url) -> bool {
    match url.host_str() {
        Some("localhost") => true,
        Some(host) => host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    }
}

pub struct Exporter {
    items: mpsc::Sender<HttpLogItem>,
    done: std_mpsc::Receiver<()>,
    thread: JoinHandle<()>,
}

impl Exporter {
    pub fn start(capacity: usize) -> std::io::Result<Self> {
        let config = Config::from_env()?;
        if config.sends_credentials_in_clear() {
            if !flag("LOG_HTTP_ALLOW_INSECURE_AUTH") {
                return Err(std::io::Error::other(
                    "LOG_HTTP_AUTH_* would be sent over plain http to a non-local endpoint; \
                     use https or set LOG_HTTP_ALLOW_INSECURE_AUTH=true",
                ));
            }
            eprintln!(
                "crypsol_logger: LOG_HTTP_ALLOW_INSECURE_AUTH is set; credentials are sent over plain http"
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
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime.block_on(run(rx, client, config)),
                    Err(e) => eprintln!("crypsol_logger: cannot start HTTP exporter runtime: {e}"),
                }
                let _ = done_tx.send(());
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

    /// Closes the queue and lets the exporter flush until `deadline`.
    pub fn shutdown(self, deadline: Instant) {
        drop(self.items);
        let remaining = deadline.saturating_duration_since(Instant::now());
        match self.done.recv_timeout(remaining) {
            Ok(()) => {
                let _ = self.thread.join();
            }
            Err(_) => eprintln!(
                "crypsol_logger: HTTP exporter did not finish before the shutdown deadline"
            ),
        }
    }
}

async fn run(mut rx: mpsc::Receiver<HttpLogItem>, client: reqwest::Client, config: Config) {
    let mut batch = Vec::with_capacity(config.batch_size);
    let mut ticker = tokio::time::interval(config.batch_interval);
    loop {
        tokio::select! {
            item = rx.recv() => match item {
                Some(item) => {
                    batch.push(item);
                    if batch.len() >= config.batch_size {
                        push(&client, &config, std::mem::take(&mut batch)).await;
                    }
                }
                None => break,
            },
            _ = ticker.tick() => {
                if !batch.is_empty() {
                    push(&client, &config, std::mem::take(&mut batch)).await;
                }
            }
        }
    }
    if !batch.is_empty() {
        push(&client, &config, batch).await;
    }
}

/// Sends one batch and reports its counted lines as delivered or failed.
async fn push(client: &reqwest::Client, config: &Config, items: Vec<HttpLogItem>) {
    let counted = items.iter().filter(|item| item.counted).count() as u64;
    if deliver(client, config, &items).await {
        record_export(counted, 0);
    } else {
        record_export(0, counted);
    }
}

/// Up to three attempts; the body is built once and shared between them.
async fn deliver(client: &reqwest::Client, config: &Config, items: &[HttpLogItem]) -> bool {
    let (body, content_type) = match config.format {
        Format::Loki => (format_loki(items, config), "application/json"),
        Format::Json => (format_json(items, config), "application/json"),
        Format::Ndjson => (format_ndjson(items, config, false), "application/x-ndjson"),
        Format::ElasticBulk => (format_ndjson(items, config, true), "application/x-ndjson"),
    };
    let body = Bytes::from(body);
    let mut delay = Duration::from_millis(200);
    for attempt in 1..=3 {
        let mut request = client
            .post(config.endpoint.clone())
            .header("Content-Type", content_type)
            .body(body.clone());
        if let Some(auth) = &config.auth {
            request = request.header("Authorization", auth);
        }
        let retryable = match request.send().await {
            Ok(response) if response.status().is_success() => return true,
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
    false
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
            endpoint: Url::parse("https://logs.example").expect("url"),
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
            counted: true,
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
        let clear = |c: &mut Config, endpoint: &str| {
            c.endpoint = Url::parse(endpoint).expect("url");
            c.sends_credentials_in_clear()
        };
        assert!(clear(&mut c, "http://loki.internal:3100"));
        assert!(clear(&mut c, "http://localhost.example.com:3100"));
        assert!(clear(&mut c, "http://127.0.0.1.example.com"));
        assert!(clear(&mut c, "http://[::2]:3100"));
        assert!(!clear(&mut c, "http://localhost:3100"));
        assert!(!clear(&mut c, "http://LOCALHOST:3100"));
        assert!(!clear(&mut c, "http://127.0.0.1:3100"));
        assert!(!clear(&mut c, "http://127.8.9.10"));
        assert!(!clear(&mut c, "http://[::1]:3100"));
        assert!(!clear(&mut c, "https://loki.internal"));
        c.auth = None;
        assert!(!clear(&mut c, "http://loki.internal:3100"));
    }
}
