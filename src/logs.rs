//! Public API. Everything from 0.3.x that callers used is kept with the same signatures;
//! 0.4 adds [`shutdown_logs`], [`set_filter`] and [`stats`].

use std::sync::OnceLock;
use std::time::Duration;

use colored::{ColoredString, Colorize};
use log::{Level, Log, Metadata, Record};

use crate::config::{Backend, Settings, flag};
use crate::{filter, pipeline};

pub use crate::pipeline::LogStats;

static SETTINGS: OnceLock<Settings> = OnceLock::new();

// Bounds how long a panicking thread waits for its record to reach the backend.
const PANIC_FLUSH_TIMEOUT: Duration = Duration::from_millis(200);

fn backend() -> Backend {
    SETTINGS
        .get()
        .map_or_else(|| Settings::from_env().backend, |s| s.backend)
}

pub fn is_log_to_cloudwatch_enabled() -> bool {
    backend() == Backend::CloudWatch
}

pub fn is_log_to_http_enabled() -> bool {
    backend() == Backend::Http
}

pub fn is_log_to_file_enabled() -> bool {
    backend() == Backend::File
}

pub fn log_file_dir() -> &'static str {
    static DIR: OnceLock<String> = OnceLock::new();
    DIR.get_or_init(|| std::env::var("LOG_FILE_DIR").unwrap_or_else(|_| "logs".to_owned()))
}

/// Reads `LOG_SHOW_LOCATION` on every call (kept for compatibility). The writer itself reads
/// it once at initialisation.
pub fn is_log_location_enabled() -> bool {
    flag("LOG_SHOW_LOCATION")
}

/// Whether `level` is enabled for `target` under the active filter (`RUST_LOG` or the last
/// [`set_filter`]). Levels above the maximum cost one relaxed atomic load.
#[inline]
pub fn is_level_enabled(level: Level, target: &str) -> bool {
    filter::enabled(level, target)
}

/// Starts the logger: reads settings once, installs the `RUST_LOG` filter, starts the writer
/// thread, routes `log` crate records from dependencies through the same pipeline, and installs
/// a panic hook that chains to the previous one. Calling it again is harmless and keeps a
/// filter set with [`set_filter`]. No Tokio runtime is required.
pub fn initialize_logs() {
    let settings = SETTINGS.get_or_init(Settings::from_env).clone();
    if !pipeline::start(settings) {
        return;
    }
    filter::install_from_env();
    // Fails only if the application installed another `log` backend; ours still serves log!.
    let _ = log::set_logger(&BRIDGE);
    install_panic_hook();
}

/// Writes everything still queued and stops the writer, waiting at most `timeout` plus 50 ms
/// to settle the counters. Lines not written or delivered by then count as `failed`.
/// Call once at the very end of `main`, after the server and background tasks stopped.
pub fn shutdown_logs(timeout: Duration) -> LogStats {
    pipeline::shutdown(timeout)
}

/// Replaces the filter at runtime without a restart, using `RUST_LOG` syntax,
/// e.g. `set_filter("warn,my_service=debug")`.
pub fn set_filter(spec: &str) -> Result<(), String> {
    filter::set(spec)
}

/// Counters for monitoring; see [`LogStats`] for the exact meaning of each.
pub fn stats() -> LogStats {
    pipeline::stats()
}

#[doc(hidden)]
#[inline]
pub fn __has_capacity(level: Level) -> bool {
    pipeline::has_capacity(level)
}

/// Plain messages are written as they are, so a newline in user input could forge extra log
/// lines; `\r` and `\n` become the two characters `\\r` and `\\n`.
#[doc(hidden)]
pub fn __escape_plain(message: String) -> String {
    if message.contains(['\r', '\n']) {
        message.replace('\r', "\\r").replace('\n', "\\n")
    } else {
        message
    }
}

#[doc(hidden)]
pub fn __submit(
    level: Level,
    stream: Option<String>,
    message: String,
    file: &'static str,
    line: u32,
) {
    pipeline::submit(level, stream, message, file, line);
}

/// Log streams. The names are part of file names and CloudWatch/Loki labels.
pub enum LogStream {
    ServerErrorResponses,
    ClientErrorResponses,
    RedirectionResponses,
    SuccessfulResponses,
    InformationalResponses,
    UnknownOrUnassigned,
    Custom(String),
}

impl LogStream {
    pub fn as_str_pub(&self) -> &str {
        match self {
            LogStream::ServerErrorResponses => "Server_Error_Responses",
            LogStream::ClientErrorResponses => "Client_Error_Responses",
            LogStream::RedirectionResponses => "Redirection_Responses",
            LogStream::SuccessfulResponses => "Successful_Responses",
            LogStream::InformationalResponses => "Informational_Responses",
            LogStream::UnknownOrUnassigned => "Unknown_Or_Unassigned",
            LogStream::Custom(s) => s,
        }
    }

    pub fn from_string(stream_name: String) -> Self {
        match stream_name.as_str() {
            "Server_Error_Responses" => LogStream::ServerErrorResponses,
            "Client_Error_Responses" => LogStream::ClientErrorResponses,
            "Redirection_Responses" => LogStream::RedirectionResponses,
            "Successful_Responses" => LogStream::SuccessfulResponses,
            "Informational_Responses" => LogStream::InformationalResponses,
            "Unknown_Or_Unassigned" => LogStream::UnknownOrUnassigned,
            _ => LogStream::Custom(stream_name),
        }
    }

    /// Debug and Trace go to the informational stream (0.3.x filed them under server errors).
    pub fn from_level(level: &Level) -> LogStream {
        match level {
            Level::Error => LogStream::ServerErrorResponses,
            Level::Warn => LogStream::ClientErrorResponses,
            Level::Info | Level::Debug | Level::Trace => LogStream::InformationalResponses,
        }
    }
}

/// `LEVEL - message`, plus `(File: f, Line: n)` when `LOG_SHOW_LOCATION=true`.
pub fn format_log_entry(level: Level, message: &str, file: &str, line: u32) -> String {
    if is_log_location_enabled() {
        format!("{level} - {message} (File: {file}, Line: {line})")
    } else {
        format!("{level} - {message}")
    }
}

/// Combines `message` and `fields` into a compact JSON object (newlines and quotes escaped).
pub fn build_structured_message(
    message: &str,
    mut fields: serde_json::Map<String, serde_json::Value>,
) -> String {
    fields.insert(
        "message".into(),
        serde_json::Value::String(message.to_owned()),
    );
    serde_json::Value::Object(fields).to_string()
}

pub fn colored_level(level: Level) -> ColoredString {
    match level {
        Level::Error => "ERROR".red().bold(),
        Level::Warn => "WARN".yellow().bold(),
        Level::Info => "INFO".green().bold(),
        Level::Debug => "DEBUG".blue().bold(),
        Level::Trace => "TRACE".magenta().bold(),
    }
}

/// Error type kept for API compatibility.
#[derive(Debug)]
pub enum Error {
    EnvVarMissing(String),
    AwsConfig(String),
    InvalidCredentials,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::EnvVarMissing(var) => write!(f, "Missing environment variable: {var}"),
            Error::AwsConfig(msg) => write!(f, "AWS configuration error: {msg}"),
            Error::InvalidCredentials => write!(f, "Invalid AWS credentials"),
        }
    }
}

impl std::error::Error for Error {}

/// Routes `log::info!` and friends from dependencies into the same pipeline and format.
struct Bridge;

static BRIDGE: Bridge = Bridge;

impl Log for Bridge {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        filter::enabled(metadata.level(), metadata.target())
    }

    fn log(&self, record: &Record<'_>) {
        // Records from the logger's own threads (e.g. the HTTP client while exporting) would
        // feed back into the exporter.
        if pipeline::is_logger_thread()
            || !self.enabled(record.metadata())
            || !pipeline::has_capacity(record.level())
        {
            return;
        }
        let mut fields = serde_json::Map::new();
        fields.insert(
            "target".into(),
            serde_json::Value::String(record.target().to_owned()),
        );
        let message = build_structured_message(&record.args().to_string(), fields);
        pipeline::submit(
            record.level(),
            None,
            message,
            record.file_static().unwrap_or("unknown"),
            record.line().unwrap_or(0),
        );
    }

    fn flush(&self) {}
}

/// Logs the panic and waits briefly for it to be written, because the process may exit right
/// after the hook. The previous hook (by default the stderr message and backtrace) runs next.
fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // On a logger thread the writer may be the one panicking; waiting could deadlock.
        if !pipeline::is_logger_thread() {
            let location = info.location().map_or_else(
                || "unknown location".to_owned(),
                |l| format!("{}:{}", l.file(), l.line()),
            );
            let payload = info
                .payload()
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str))
                .unwrap_or("non-string panic payload");
            let mut fields = serde_json::Map::new();
            fields.insert("location".into(), serde_json::Value::String(location));
            pipeline::submit(
                Level::Error,
                None,
                build_structured_message(&format!("panic: {payload}"), fields),
                file!(),
                line!(),
            );
            pipeline::flush(PANIC_FLUSH_TIMEOUT);
        }
        previous(info);
    }));
}
