//! Structured, non-blocking logging for Rust services.
//!
//! `log!` checks the level (one atomic load when disabled), checks queue space, formats on the
//! caller and hands the line to a bounded queue. One background thread writes it to the
//! console, a file, or an exporter thread for HTTP (Loki, Elasticsearch) or CloudWatch. The
//! caller never blocks, never does I/O and does not need a Tokio runtime.

mod config;
mod file_sink;
mod filter;
mod pipeline;

#[cfg(feature = "cloudwatch")]
mod cloudwatch;
#[cfg(feature = "http")]
mod http_backend;

pub mod logs;

pub use log::Level;
#[doc(hidden)]
pub use serde_json;

/// Internal helper: inserts structured key-value pairs into a `serde_json::Map`,
/// supporting both `Display` (`=>`) and `Debug` (`=>?`) formatting.
#[macro_export]
#[doc(hidden)]
macro_rules! __crypsol_kv {
    // Debug field, more fields follow
    ($map:ident; $key:literal => ? $val:expr, $($rest:tt)+) => {
        $map.insert($key.to_string(), $crate::serde_json::Value::String(format!("{:?}", $val)));
        $crate::__crypsol_kv!($map; $($rest)+);
    };
    // Display field, more fields follow
    ($map:ident; $key:literal => $val:expr, $($rest:tt)+) => {
        $map.insert($key.to_string(), $crate::serde_json::Value::String(format!("{}", $val)));
        $crate::__crypsol_kv!($map; $($rest)+);
    };
    // Debug field, last (optional trailing comma)
    ($map:ident; $key:literal => ? $val:expr $(,)?) => {
        $map.insert($key.to_string(), $crate::serde_json::Value::String(format!("{:?}", $val)));
    };
    // Display field, last (optional trailing comma)
    ($map:ident; $key:literal => $val:expr $(,)?) => {
        $map.insert($key.to_string(), $crate::serde_json::Value::String(format!("{}", $val)));
    };
}

/// Logs a message at `level`. Disabled levels do not evaluate the message or fields.
///
/// ```ignore
/// log!(Level::Info, "User logged in"; "user_id" => user_id, "ip" => ip);
/// log!(Level::Error, "Query failed"; "component" => "Db", "error" =>? e);
/// log!(Level::Warn, "plain message {}", value);
/// ```
#[macro_export]
macro_rules! log {
    ($level:expr, $fmt:literal $(, $fmtarg:expr)* ; $($fields:tt)+) => {{
        let level: $crate::Level = $level;
        if $crate::logs::is_level_enabled(level, module_path!()) && $crate::logs::__has_capacity(level) {
            let message_str = format!($fmt $(, $fmtarg)*);
            let mut fields = $crate::serde_json::Map::new();
            $crate::__crypsol_kv!(fields; $($fields)+);
            $crate::logs::__submit(level, None, $crate::logs::build_structured_message(&message_str, fields), file!(), line!());
        }
    }};
    ($level:expr, $($arg:tt)+) => {{
        let level: $crate::Level = $level;
        if $crate::logs::is_level_enabled(level, module_path!()) && $crate::logs::__has_capacity(level) {
            $crate::logs::__submit(level, None, $crate::logs::__escape_plain(format!($($arg)+)), file!(), line!());
        }
    }};
}

/// Like [`log!`], but into a named stream (a separate file / CloudWatch stream / Loki label).
///
/// ```ignore
/// log_custom!(Level::Info, "Orders", "order placed"; "order_id" => id, "total" => amount);
/// ```
#[macro_export]
macro_rules! log_custom {
    ($level:expr, $log_stream:expr, $fmt:literal $(, $fmtarg:expr)* ; $($fields:tt)+) => {{
        let level: $crate::Level = $level;
        if $crate::logs::is_level_enabled(level, module_path!()) && $crate::logs::__has_capacity(level) {
            let message_str = format!($fmt $(, $fmtarg)*);
            let mut fields = $crate::serde_json::Map::new();
            $crate::__crypsol_kv!(fields; $($fields)+);
            $crate::logs::__submit(level, Some($log_stream.to_string()), $crate::logs::build_structured_message(&message_str, fields), file!(), line!());
        }
    }};
    ($level:expr, $log_stream:expr, $($arg:tt)+) => {{
        let level: $crate::Level = $level;
        if $crate::logs::is_level_enabled(level, module_path!()) && $crate::logs::__has_capacity(level) {
            $crate::logs::__submit(level, Some($log_stream.to_string()), $crate::logs::__escape_plain(format!($($arg)+)), file!(), line!());
        }
    }};
}
