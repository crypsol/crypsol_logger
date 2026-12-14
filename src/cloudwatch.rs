//! AWS CloudWatch Logs backend on its own thread and single-threaded runtime.
//!
//! The AWS calls are those of 0.3.x (group/stream creation, sequence tokens, throttling
//! retry); what changed is that batches are sent sequentially by one exporter instead of one
//! spawned task per batch, and the caches are plain fields owned by that exporter.

use std::collections::{HashMap, HashSet};
use std::env;
use std::sync::mpsc as std_mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use aws_config::{Region, SdkConfig};
use aws_sdk_cloudwatchlogs::config::{Credentials, SharedCredentialsProvider};
use aws_sdk_cloudwatchlogs::operation::put_log_events::PutLogEventsError;
use aws_sdk_cloudwatchlogs::types::InputLogEvent;
use aws_sdk_cloudwatchlogs::{Client, error::SdkError};
use tokio::sync::mpsc;

use crate::config::number;
use crate::pipeline::{mark_logger_thread, record_export};

pub struct CloudWatchItem {
    pub stream: String,
    pub message: String,
    pub timestamp_ms: i64,
    /// False for the logger's own reports, which are not part of `LogStats`.
    pub counted: bool,
}

pub struct Exporter {
    items: mpsc::Sender<CloudWatchItem>,
    done: std_mpsc::Receiver<()>,
    thread: JoinHandle<()>,
}

/// One stream's pending events and how many of them count in `LogStats`.
#[derive(Default)]
struct Batch {
    events: Vec<InputLogEvent>,
    counted: u64,
}

impl Exporter {
    pub fn start(capacity: usize, group: &str) -> std::io::Result<Self> {
        let region =
            Region::new(env::var("CLOUDWATCH_AWS_REGION").unwrap_or_else(|_| "us-east-1".into()));
        let (Ok(access_key), Ok(secret_key)) = (
            env::var("CLOUDWATCH_AWS_ACCESS_KEY"),
            env::var("CLOUDWATCH_AWS_SECRET_KEY"),
        ) else {
            return Err(std::io::Error::other(
                "CLOUDWATCH_AWS_ACCESS_KEY and CLOUDWATCH_AWS_SECRET_KEY are required",
            ));
        };
        let credentials = SharedCredentialsProvider::new(Credentials::new(
            access_key,
            secret_key,
            None,
            None,
            "crypsol_logger",
        ));
        let client = Client::new(
            &SdkConfig::builder()
                .region(region)
                .credentials_provider(credentials)
                .build(),
        );
        let batch_size = usize::try_from(number("LOG_BATCH_SIZE", 256))
            .unwrap_or(256)
            .clamp(1, 10_000);
        let interval = Duration::from_secs(number("BATCH_TIMEOUT", 1).max(1));
        let group = group.to_owned();

        let (items, rx) = mpsc::channel(capacity);
        let (done_tx, done) = std_mpsc::sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("crypsol-logger-cloudwatch".into())
            .spawn(move || {
                mark_logger_thread();
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime.block_on(
                        State {
                            client,
                            group,
                            groups: HashSet::new(),
                            streams: HashSet::new(),
                            tokens: HashMap::new(),
                        }
                        .run(rx, batch_size, interval),
                    ),
                    Err(e) => {
                        eprintln!("crypsol_logger: cannot start CloudWatch exporter runtime: {e}");
                    }
                }
                let _ = done_tx.send(());
            })?;
        Ok(Self {
            items,
            done,
            thread,
        })
    }

    pub fn send(&self, item: CloudWatchItem) -> bool {
        self.items.try_send(item).is_ok()
    }

    /// Closes the queue and lets the exporter flush until `deadline`.
    pub fn shutdown(self, deadline: Instant) {
        drop(self.items);
        match self
            .done
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            Ok(()) => {
                let _ = self.thread.join();
            }
            Err(_) => eprintln!(
                "crypsol_logger: CloudWatch exporter did not finish before the shutdown deadline"
            ),
        }
    }
}

struct State {
    client: Client,
    group: String,
    groups: HashSet<String>,
    streams: HashSet<String>,
    tokens: HashMap<String, Option<String>>,
}

impl State {
    async fn run(
        mut self,
        mut rx: mpsc::Receiver<CloudWatchItem>,
        batch_size: usize,
        interval: Duration,
    ) {
        let mut batches: HashMap<String, Batch> = HashMap::new();
        let mut pending = 0usize;
        let mut ticker = tokio::time::interval(interval);
        loop {
            tokio::select! {
                item = rx.recv() => match item {
                    Some(item) => {
                        match InputLogEvent::builder().message(item.message).timestamp(item.timestamp_ms).build() {
                            Ok(event) => {
                                let batch = batches.entry(item.stream).or_default();
                                batch.events.push(event);
                                batch.counted += u64::from(item.counted);
                                pending += 1;
                            }
                            Err(_) => record_export(0, u64::from(item.counted)),
                        }
                        if pending >= batch_size {
                            self.flush_all(&mut batches).await;
                            pending = 0;
                        }
                    }
                    None => break,
                },
                _ = ticker.tick() => {
                    self.flush_all(&mut batches).await;
                    pending = 0;
                }
            }
        }
        self.flush_all(&mut batches).await;
    }

    async fn flush_all(&mut self, batches: &mut HashMap<String, Batch>) {
        for (stream, mut batch) in batches.drain() {
            if batch.events.is_empty() {
                continue;
            }
            batch.events.sort_by_key(InputLogEvent::timestamp);
            match self.put(&stream, batch.events).await {
                Ok(()) => record_export(batch.counted, 0),
                Err(e) => {
                    eprintln!("crypsol_logger: CloudWatch put failed for stream {stream}: {e}");
                    record_export(0, batch.counted);
                }
            }
        }
    }

    async fn put(&mut self, stream: &str, events: Vec<InputLogEvent>) -> Result<(), String> {
        self.ensure_stream(stream).await?;
        let token = self.tokens.get(stream).cloned().flatten();
        let result = match self.put_once(stream, token, events.clone()).await {
            Err(e) if matches!(e.as_ref(), SdkError::ServiceError(se) if matches!(se.err(), PutLogEventsError::InvalidSequenceTokenException(_))) =>
            {
                let fresh = self.latest_token(stream).await;
                self.put_once(stream, fresh, events).await
            }
            other => other,
        };
        match result {
            Ok(next) => {
                self.tokens.insert(stream.to_owned(), next);
                Ok(())
            }
            Err(e) => {
                if e.as_service_error()
                    .is_some_and(PutLogEventsError::is_resource_not_found_exception)
                {
                    // Deleted outside this process: forget it so the next batch recreates it
                    // instead of failing until restart.
                    self.groups.remove(&self.group);
                    self.streams.remove(stream);
                    self.tokens.remove(stream);
                }
                Err(format!("{e:?}"))
            }
        }
    }

    async fn put_once(
        &self,
        stream: &str,
        token: Option<String>,
        events: Vec<InputLogEvent>,
    ) -> Result<Option<String>, Box<SdkError<PutLogEventsError>>> {
        let mut request = self
            .client
            .put_log_events()
            .log_group_name(&self.group)
            .log_stream_name(stream)
            .set_log_events(Some(events));
        if let Some(token) = token {
            request = request.sequence_token(token);
        }
        request
            .send()
            .await
            .map(|resp| resp.next_sequence_token().map(str::to_owned))
            .map_err(Box::new)
    }

    async fn latest_token(&self, stream: &str) -> Option<String> {
        let resp = self
            .client
            .describe_log_streams()
            .log_group_name(&self.group)
            .log_stream_name_prefix(stream)
            .send()
            .await
            .ok()?;
        resp.log_streams()
            .iter()
            .find(|s| s.log_stream_name() == Some(stream))
            .and_then(|s| s.upload_sequence_token().map(str::to_owned))
    }

    /// Describes before creating, as 0.3.x did, so credentials without create permissions
    /// keep working when the group and stream already exist.
    async fn ensure_stream(&mut self, stream: &str) -> Result<(), String> {
        if !self.groups.contains(&self.group) {
            let found = with_throttle_retry(|| {
                self.client
                    .describe_log_groups()
                    .log_group_name_prefix(&self.group)
                    .send()
            })
            .await
            .map_err(|e| format!("{e:?}"))?
            .log_groups()
            .iter()
            .any(|g| g.log_group_name() == Some(self.group.as_str()));
            if !found {
                match with_throttle_retry(|| {
                    self.client
                        .create_log_group()
                        .log_group_name(&self.group)
                        .send()
                })
                .await
                {
                    Ok(_) => {}
                    Err(e) if format!("{e:?}").contains("ResourceAlreadyExists") => {}
                    Err(e) => return Err(format!("{e:?}")),
                }
            }
            self.groups.insert(self.group.clone());
        }
        if !self.streams.contains(stream) {
            let found = with_throttle_retry(|| {
                self.client
                    .describe_log_streams()
                    .log_group_name(&self.group)
                    .log_stream_name_prefix(stream)
                    .send()
            })
            .await
            .map_err(|e| format!("{e:?}"))?
            .log_streams()
            .iter()
            .any(|s| s.log_stream_name() == Some(stream));
            if !found {
                match with_throttle_retry(|| {
                    self.client
                        .create_log_stream()
                        .log_group_name(&self.group)
                        .log_stream_name(stream)
                        .send()
                })
                .await
                {
                    Ok(_) => {}
                    Err(e) if format!("{e:?}").contains("ResourceAlreadyExists") => {}
                    Err(e) => return Err(format!("{e:?}")),
                }
            }
            self.streams.insert(stream.to_owned());
        }
        Ok(())
    }
}

async fn with_throttle_retry<F, Fut, T, E>(mut op: F) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
    E: std::fmt::Debug,
{
    let mut delay = Duration::from_millis(100);
    for _ in 0..3 {
        match op().await {
            Err(e) if format!("{e:?}").contains("Throttling") => {
                tokio::time::sleep(delay).await;
                delay *= 2;
            }
            other => return other,
        }
    }
    op().await
}
