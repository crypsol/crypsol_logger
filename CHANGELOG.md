# Changelog

All notable changes to `crypsol_logger` will be documented in this file.

## [0.4.1] - 2026-12-13

### Changed
- `LogStats.written` counts lines delivered by the HTTP/CloudWatch endpoint, reported back by
  the exporter, instead of lines handed to the exporter. Lines still undelivered when the
  `shutdown_logs` deadline passes, and lines still queued at that point, count as `failed`
  (exporters used to report 0 failures when they missed the deadline). `shutdown_logs` waits up
  to 50 ms past its timeout for these counters to settle.
- Info, Debug and Trace lines are refused once the queue is 90% full; Warn and Error may use the
  whole queue.
- The panic hook chains to the previously installed hook (by default Rust's message and
  backtrace) instead of replacing it, and no longer prints its own `PANIC at` line. After
  queueing the panic record it asks the writer to flush and waits up to 200 ms (usually under
  50 ms), except on the logger's own threads. This also applies to panics that are later caught,
  for example in Tokio tasks.
- `shutdown_logs` retries its request while the control queue is full, and after the writer
  exits counts every accepted line that was neither written nor failed as failed.
- Console flush failures count as `io_errors`. Setting `LOG_HTTP_ALLOW_INSECURE_AUTH=true` prints
  a warning when credentials go over plain http.
- Basic auth over plain `http` to a host other than `localhost`, `127.0.0.0/8` or `::1` stops
  the HTTP exporter from starting (logs go to the console, with the reason on stderr) unless
  `LOG_HTTP_ALLOW_INSECURE_AUTH=true`. The host is taken from the parsed URL; an invalid
  `LOG_HTTP_ENDPOINT` also falls back to the console.
- The writer checks for flush/shutdown requests at least every 50 ms, also with a long
  `LOG_FLUSH_INTERVAL_MS`.
- HTTP request bodies are built once per batch as `bytes::Bytes`; retries no longer copy them
  (`bytes` is a new dependency of the `http` feature).

### Added
- `LogStats.io_errors`: failed console/file writes, rotations, flushes (including the final
  flush) and retention runs. The rate-limited stderr message is kept.
- `LOG_MAX_MESSAGE_BYTES` (default 65536): longer messages, including panic messages, are cut on
  a character boundary before queueing and end with `...[truncated]`. A cut structured line is
  not valid JSON.
- `LOG_MAX_OPEN_STREAMS` (default 64): above this many open stream files the least recently
  used one is flushed and closed; it is reopened in append mode on its next line.
- `LOG_HTTP_ALLOW_INSECURE_AUTH` (default false).

### Fixed
- Plain `log!` / `log_custom!` messages containing carriage returns or newlines could forge
  extra log lines; these are now written as the two characters `\r` and `\n`.
- A second `initialize_logs()` reset a filter set with `set_filter` back to `RUST_LOG`.
- File flush stopped at the first failing stream; it now flushes every stream and returns the
  first error.
- Retention could delete files that another process sharing `LOG_FILE_DIR`/`LOG_GROUP` was still
  writing; files modified within the last 10 minutes are never deleted.
- CloudWatch: after a log group or stream was deleted externally every put failed until restart;
  a `ResourceNotFoundException` now clears the cached group/stream so the next batch recreates it.

## [0.4.0] - 2026-12-13

### Changed
- Non-blocking pipeline: `log!` checks the level, checks queue space, formats, and hands the line
  to a bounded queue. One writer thread writes in order. No task is spawned per line and the
  caller never blocks or does I/O. Measured in a 1 KiB JSON HTTP service with an access line
  per request: saturated throughput with file logging went from 32.1k to 55.9k req/s, p50 from
  100 us to 54 us.
- File backend keeps one buffered handle per stream, flushes every `LOG_FLUSH_INTERVAL_MS`,
  rotates by date and by `LOG_MAX_FILE_MB`, and runs retention on a timer.
- HTTP and CloudWatch export run on their own threads with bounded queues, sequential batches
  and bounded retries.
- Dependencies' `log` records use this logger's pipeline and format (replaces `env_logger`).
- No Tokio runtime or `chrono` dependency needed in calling code.
- Debug and Trace lines go to `Informational_Responses`.
- HTTP/CloudWatch batch defaults: 256 lines / 1 s.

### Added
- `logs::shutdown_logs(timeout)`, `logs::set_filter(spec)`, `logs::stats()` (`LogStats`).
- `LOG_QUEUE_CAPACITY`, `LOG_FLUSH_INTERVAL_MS`, `LOG_MAX_FILE_MB`, `LOG_CLEANUP_INTERVAL_SECS`,
  `LOG_HTTP_BATCH_INTERVAL_MS`, and `LOG_HTTP_FORMAT=es_bulk`.

### Fixed
- Retention could delete any file under `LOG_FILE_DIR`, including other services' and active
  logs; it now deletes only this logger's closed files in its own directory.
- `log_custom!` stream names could escape the log directory (`../`); they are sanitised.
- Lines could be reordered, and were lost at exit; ordering is now preserved and
  `shutdown_logs` drains the queue.
- HTTP error output could include response bodies; only the status is printed now.
- `initialize_logs()` panicked when called twice or when another `log` backend was installed.
- Panic hook no longer unwraps the panic location.

### Removed
- Public internals `write_log_to_file`, `cleanup_logs`, `custom_cloudwatch_log`, `queue_http_log`
  and the `http_backend` module.

## [0.3.6] - 2026-08-06

### Fixed
- `log!` / `log_custom!` now honour `RUST_LOG` (via `env_logger` / `log` crate filters).
  Previously console/file/CloudWatch/HTTP paths always emitted, so `RUST_LOG=Error` did not hide Info/Warn app logs.
- Added `logs::is_level_enabled(level, target)` used by both macros before formatting or dispatching.

### Behaviour
| `RUST_LOG` | App `log!` | Third-party (`log` crate, e.g. clickhouse) |
|------------|------------|-----------------------------------------------|
| `Error` | Error only | Error only |
| `Warn` | Warn + Error | Warn + Error |
| `Info` | Info + Warn + Error | Info + Warn + Error |
| `Debug` | Debug + Info + Warn + Error | Debug + Info + Warn + Error |
| `Trace` | All levels | All levels |

## [0.3.5] - 2026-03-30

### Breaking Changes
- Default features are now `console` + `file` only.
  Projects using CloudWatch or HTTP backends must explicitly enable those features.

### Added
- Feature flags: `console`, `file`, `cloudwatch`, `http`.
- Stub functions for disabled backends so macros compile regardless of selected features.
- HTTP proxy via `logs::queue_http_log` to keep macro code independent of feature gates.

### Changed
- `aws-config`, `aws-sdk-cloudwatchlogs` are now optional (behind `cloudwatch`).
- `reqwest`, `base64` are now optional (behind `http`).
- `http_backend` module compiled only when `http` feature is enabled.
- All CloudWatch statics and functions gated behind `#[cfg(feature = "cloudwatch")]`.
- All file logging statics and functions gated behind `#[cfg(feature = "file")]`.
- HTTP-related statics and `is_log_to_http_enabled` gated behind `#[cfg(feature = "http")]`.

### Migration from 0.3.x
- If you only use console/file logging: just bump the version, no other changes needed.
- If you use CloudWatch: add `features = ["cloudwatch"]`.
- If you use Loki/Elasticsearch/HTTP: add `features = ["http"]`.
- If you use everything: add `features = ["console", "file", "cloudwatch", "http"]`.

## [0.3.4] - 2026-03-27

### Added
- Support for debug formatting (`=>?`) for structured log fields.

## [0.3.3] - 2026-03-27

### Added
- Basic Auth support for HTTP backend (`LOG_HTTP_AUTH_USER`, `LOG_HTTP_AUTH_TOKEN`).
- `LOG_GROUP` env var replaces `AWS_LOG_GROUP` (backward compatible).

## [0.3.2] - 2026-03-27

### Fixed
- Reverted `Value::from` to `format!()` for backward compatibility with `Display`-only types.

## [0.3.1] - 2026-03-27

### Fixed
- AccessDenied credential masking in error messages.
- Cleanup throttling for file backend.

### Changed
- Type-preserving structured fields.
- Clippy cleanup.

## [0.3.0] - 2026-03-27

### Added
- HTTP push backend (Loki, Elasticsearch, custom endpoints).
- File logging backend with automatic retention and cleanup.
- Console fallback when no backend is enabled.
- Structured JSON logging with `log!` key-value syntax.
- `log_custom!` macro for custom stream names.

## [0.2.2] - 2026-03-22

### Added
- Structured logging with key-value pairs.

## [0.2.1] - 2025-07-24

### Changed
- Enhanced logging, AWS throttling retry logic, version upgrades.

## [0.2.0] - 2025-06-30

### Added
- Local file logging and additional configuration controls.

## [0.1.0] - 2025-04-25

### Added
- Initial release with CloudWatch backend.
