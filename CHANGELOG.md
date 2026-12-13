# Changelog

All notable changes to `crypsol_logger` will be documented in this file.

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
