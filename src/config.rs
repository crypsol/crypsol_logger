//! Logger settings, read from the environment once in `initialize_logs`.

use std::env;
use std::path::PathBuf;
use std::time::Duration;

/// The single backend that receives log lines. Precedence matches 0.3.x:
/// CloudWatch, then HTTP, then file, then console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Console,
    File,
    Http,
    CloudWatch,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub backend: Backend,
    pub group: String,
    pub show_location: bool,
    pub queue_capacity: usize,
    pub max_message_bytes: usize,
    pub flush_interval: Duration,
    pub file_dir: PathBuf,
    pub max_file_bytes: u64,
    pub retention: Duration,
    pub retention_bytes: u64,
    pub delete_batch_bytes: u64,
    pub cleanup_interval: Duration,
    pub max_open_streams: usize,
}

pub fn flag(name: &str) -> bool {
    env::var(name)
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

pub fn number(name: &str, default: u64) -> u64 {
    env::var(name)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

pub fn group() -> String {
    env::var("LOG_GROUP")
        .or_else(|_| env::var("AWS_LOG_GROUP"))
        .unwrap_or_else(|_| "default".to_owned())
}

const MB: u64 = 1024 * 1024;

impl Settings {
    pub fn from_env() -> Self {
        let backend = if cfg!(feature = "cloudwatch") && flag("LOG_TO_CLOUDWATCH") {
            Backend::CloudWatch
        } else if cfg!(feature = "http") && flag("LOG_TO_HTTP") {
            Backend::Http
        } else if cfg!(feature = "file") && flag("LOG_TO_FILE") {
            Backend::File
        } else {
            Backend::Console
        };
        Self {
            backend,
            group: group(),
            show_location: flag("LOG_SHOW_LOCATION"),
            queue_capacity: usize::try_from(number("LOG_QUEUE_CAPACITY", 16_384))
                .unwrap_or(16_384)
                .max(16),
            max_message_bytes: usize::try_from(number("LOG_MAX_MESSAGE_BYTES", 64 * 1024))
                .unwrap_or(64 * 1024)
                .max(1),
            flush_interval: Duration::from_millis(number("LOG_FLUSH_INTERVAL_MS", 100).max(1)),
            file_dir: PathBuf::from(env::var("LOG_FILE_DIR").unwrap_or_else(|_| "logs".to_owned())),
            max_file_bytes: number("LOG_MAX_FILE_MB", 256).max(1) * MB,
            retention: Duration::from_secs(number("LOG_RETENTION_DAYS", 30) * 24 * 3600),
            retention_bytes: number("LOG_RETENTION_SIZE_MB", 512) * MB,
            delete_batch_bytes: number("LOG_DELETE_BATCH_MB", 100) * MB,
            cleanup_interval: Duration::from_secs(number("LOG_CLEANUP_INTERVAL_SECS", 600).max(1)),
            max_open_streams: usize::try_from(number("LOG_MAX_OPEN_STREAMS", 64))
                .unwrap_or(64)
                .max(1),
        }
    }
}
