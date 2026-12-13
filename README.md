# crypsol_logger

Structured, non-blocking logger for Rust services, with **console**, **file**, **HTTP push**
(Grafana Loki, Elasticsearch/OpenSearch, any JSON endpoint) and **AWS CloudWatch** backends.

`log!` never blocks the calling thread and never does I/O. It checks the level (one atomic load
when the level is disabled), checks that the queue has room, formats the line and hands it to a
bounded queue. A single background thread writes lines in order. HTTP and CloudWatch run on
their own exporter threads, so a slow endpoint cannot slow down your service or your file logs.
No Tokio runtime is required to log.

## Installation

```toml
# Default: console + file
crypsol_logger = "0.4"

# Console only
crypsol_logger = { version = "0.4", default-features = false, features = ["console"] }

# HTTP push (Loki, Elasticsearch, ...)
crypsol_logger = { version = "0.4", features = ["http"] }

# CloudWatch
crypsol_logger = { version = "0.4", features = ["cloudwatch"] }
```

| Feature | Default | Pulls in |
|---|---|---|
| `console` | yes | none |
| `file` | yes | none |
| `http` | no | `reqwest`, `base64`, `tokio` (exporter thread only) |
| `cloudwatch` | no | `aws-config`, `aws-sdk-cloudwatchlogs`, `tokio` (exporter thread only) |

`Level` is re-exported; you do not need the `log` crate.

## Usage

```rust
use std::time::Duration;
use crypsol_logger::{Level, log, log_custom, logs};

fn main() {
    logs::initialize_logs();                       // once, after loading .env

    log!(Level::Info, "Server started");
    log!(Level::Info, "User {} logged in", user_id; "ip" => ip, "role" => role);
    log!(Level::Error, "Query failed"; "component" => "Db", "error" =>? err); // =>? uses Debug
    log_custom!(Level::Info, "Payments", "charge created"; "tx" => tx_id);

    // ... run the service ...

    let stats = logs::shutdown_logs(Duration::from_secs(5)); // write what is queued, then stop
    if stats.dropped > 0 { eprintln!("{} log lines dropped", stats.dropped); }
}
```

Structured calls produce one JSON object per line (quotes and newlines are escaped):

```
[2026-12-13 20:08:35.811] INFO - {"ip":"10.0.0.1","message":"User 42 logged in","role":"admin"}
```

Disabled levels do not evaluate the message or the field expressions.

### Runtime level changes

```rust
logs::set_filter("warn,my_service=debug")?;   // RUST_LOG syntax, no restart
```

Expose it behind an authenticated admin endpoint if you need to turn on debug logging in
production temporarily.

### Monitoring the logger

`logs::stats()` returns `LogStats { accepted, written, dropped, failed }`:
`dropped` counts lines refused because the queue was full; `failed` counts lines a backend could
not write or deliver. When lines are lost the writer also logs one summary line per second.

## Configuration

All settings are environment variables, read once by `initialize_logs()`.

### Level

`RUST_LOG` with `env_logger` syntax, including per-crate filters, e.g. `info,sqlx=warn`.
Unset or invalid: errors only. Applies to `log!`/`log_custom!` and to dependencies that use the
`log` crate; their records go through the same pipeline and format, with a `target` field.

### Backend selection (first enabled wins: CloudWatch, HTTP, file, console)

| Variable | Default | |
|---|---|---|
| `LOG_TO_CLOUDWATCH` | `false` | needs feature `cloudwatch` |
| `LOG_TO_HTTP` | `false` | needs feature `http` |
| `LOG_TO_FILE` | `false` | needs feature `file` |
| `LOG_GROUP` | `default` | service name: file directory, Loki `job`, CloudWatch group (`AWS_LOG_GROUP` still accepted) |
| `LOG_SHOW_LOCATION` | `false` | append `(File: ..., Line: ...)` |

### Pipeline

| Variable | Default | |
|---|---|---|
| `LOG_QUEUE_CAPACITY` | `16384` | lines buffered before new lines are dropped |
| `LOG_FLUSH_INTERVAL_MS` | `100` | console/file flush interval; also the maximum delay before a line is written |

### File backend

Files: `{LOG_FILE_DIR}/{LOG_GROUP}/{YYYY-MM-DD}-{stream}.log`, and `{YYYY-MM-DD}-{stream}.{n}.log`
after size rotation. Streams: `Server_Error_Responses` (Error), `Client_Error_Responses` (Warn),
`Informational_Responses` (Info, Debug, Trace), or the `log_custom!` name.

| Variable | Default | |
|---|---|---|
| `LOG_FILE_DIR` | `logs` | |
| `LOG_MAX_FILE_MB` | `256` | rotate a file at this size |
| `LOG_RETENTION_DAYS` | `30` | delete closed files older than this |
| `LOG_RETENTION_SIZE_MB` | `512` | above this total, delete the oldest closed files... |
| `LOG_DELETE_BATCH_MB` | `100` | ...until this much was freed |
| `LOG_CLEANUP_INTERVAL_SECS` | `600` | how often retention runs |

Retention only deletes files this logger created (`YYYY-MM-DD-*.log`) in its own
`{LOG_FILE_DIR}/{LOG_GROUP}` directory, and never a file that is currently open.

### HTTP backend

| Variable | Default | |
|---|---|---|
| `LOG_HTTP_ENDPOINT` | `http://localhost:3100/loki/api/v1/push` | |
| `LOG_HTTP_FORMAT` | `loki` | `loki`, `json`, `ndjson`, `es_bulk` (Elasticsearch/OpenSearch `_bulk` with action lines) |
| `LOG_HTTP_BATCH_SIZE` | `256` | lines per request |
| `LOG_HTTP_BATCH_INTERVAL_MS` | `1000` | send a partial batch after this long (`LOG_HTTP_TIMEOUT_SECS` still accepted) |
| `LOG_HTTP_LABELS` | | `key1=val1,key2=val2`, added to every entry |
| `LOG_HTTP_AUTH_USER` / `LOG_HTTP_AUTH_TOKEN` | | Basic auth; use an `https` endpoint (a warning is printed otherwise) |

Batches are sent one at a time, up to 3 attempts on network errors, 429 and 5xx. Error reports
contain only the HTTP status, never the response body.

### CloudWatch backend

| Variable | Default | |
|---|---|---|
| `CLOUDWATCH_AWS_ACCESS_KEY` / `CLOUDWATCH_AWS_SECRET_KEY` | | required; without them logs go to the console |
| `CLOUDWATCH_AWS_REGION` | `us-east-1` | |
| `LOG_BATCH_SIZE` | `256` | events per request |
| `BATCH_TIMEOUT` | `1` (seconds) | send a partial batch after this long |

## Delivery semantics

- Lines from one thread are written in the order they were logged.
- Nothing blocks the caller: when the queue is full, new lines are dropped and counted.
- File and console output are flushed every `LOG_FLUSH_INTERVAL_MS`; a crash can lose at most
  that window plus what is queued. Call `shutdown_logs` on a clean exit.
- HTTP and CloudWatch are at-most-once after 3 attempts. Use a durable journal or outbox, not a
  logger, for audit or business events that must never be lost.

## Migrating from 0.3.x

- Code using `log!`, `log_custom!` and `initialize_logs()` compiles unchanged.
- Add `logs::shutdown_logs(Duration::from_secs(5))` at the end of `main` so the last lines are written.
- Callers no longer need `tokio` or `chrono` for the macros; remove them if they were only there for logging.
- `initialize_logs()` can be called more than once and no longer panics when another `log` backend exists.
- Dependency logs (`log` crate) now use this logger's format and backend instead of `env_logger` on stderr.
- Debug and Trace lines go to `Informational_Responses` (they were filed under `Server_Error_Responses`).
- Removed public internals: `logs::write_log_to_file`, `logs::cleanup_logs`, `logs::custom_cloudwatch_log`,
  `logs::queue_http_log`, the `http_backend` module.
- Defaults changed: HTTP and CloudWatch batches 256 lines / 1 s (were 10 lines / 5 s).

## License

MIT
