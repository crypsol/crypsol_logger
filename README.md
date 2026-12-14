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
| `http` | no | `reqwest`, `base64`, `bytes`, `tokio` (exporter thread only) |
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

In plain (non-structured) messages, carriage returns and newlines are written as the two
characters `\r` and `\n`, so user input cannot forge extra log lines. Messages longer than `LOG_MAX_MESSAGE_BYTES` are cut
on a character boundary and end with `...[truncated]`; a cut structured line is no longer valid
JSON.

### Runtime level changes

```rust
logs::set_filter("warn,my_service=debug")?;   // RUST_LOG syntax, no restart
```

Expose it behind an authenticated admin endpoint if you need to turn on debug logging in
production temporarily.

### Monitoring the logger

`logs::stats()` returns `LogStats { accepted, written, dropped, failed, io_errors }`:

| Field | Meaning |
|---|---|
| `accepted` | lines taken into the queue |
| `written` | accepted lines written to the console or a file; with HTTP/CloudWatch, lines the endpoint accepted (not lines handed to the exporter) |
| `dropped` | lines refused because the queue was full, or logged after `shutdown_logs`; never part of `accepted` |
| `failed` | accepted lines lost: the write or export failed, or the line was still queued or undelivered at the shutdown deadline |
| `io_errors` | failed console/file operations (write, rotation, flush including the final one, retention); not a line count |

`accepted = written + failed + in flight` (queued, or sent to an exporter that has not answered
yet); a completed `shutdown_logs` leaves nothing in flight. When lines are lost the writer also
logs one summary line per second.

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
| `LOG_QUEUE_CAPACITY` | `16384` | lines buffered before new lines are dropped; Info, Debug and Trace are refused at 90% so the last tenth stays free for Warn and Error |
| `LOG_MAX_MESSAGE_BYTES` | `65536` | longer messages (including panic messages) are truncated before queueing |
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
| `LOG_MAX_OPEN_STREAMS` | `64` | open stream files; above this the least recently used is flushed and closed, and reopened (append) on its next line |

Retention only deletes files this logger created (`YYYY-MM-DD-*.log`) in its own
`{LOG_FILE_DIR}/{LOG_GROUP}` directory, never a file that is currently open, and never a file
modified within the last 10 minutes (another process sharing the directory may be writing it).

### HTTP backend

| Variable | Default | |
|---|---|---|
| `LOG_HTTP_ENDPOINT` | `http://localhost:3100/loki/api/v1/push` | |
| `LOG_HTTP_FORMAT` | `loki` | `loki`, `json`, `ndjson`, `es_bulk` (Elasticsearch/OpenSearch `_bulk` with action lines) |
| `LOG_HTTP_BATCH_SIZE` | `256` | lines per request |
| `LOG_HTTP_BATCH_INTERVAL_MS` | `1000` | send a partial batch after this long (`LOG_HTTP_TIMEOUT_SECS` still accepted) |
| `LOG_HTTP_LABELS` | | `key1=val1,key2=val2`, added to every entry |
| `LOG_HTTP_AUTH_USER` / `LOG_HTTP_AUTH_TOKEN` | | Basic auth; needs an `https` endpoint unless the host is `localhost`, `127.0.0.0/8` or `::1` |
| `LOG_HTTP_ALLOW_INSECURE_AUTH` | `false` | allow Basic auth over plain `http` to other hosts |

With credentials, a plain `http` endpoint on any other host (or an invalid `LOG_HTTP_ENDPOINT`)
does not start the HTTP exporter: logs go to the console and the reason is printed on stderr.
Batches are sent one at a time, up to 3 attempts on network errors, 429 and 5xx. Error reports
contain only the HTTP status, never the response body.

### CloudWatch backend

| Variable | Default | |
|---|---|---|
| `CLOUDWATCH_AWS_ACCESS_KEY` / `CLOUDWATCH_AWS_SECRET_KEY` | | required; without them logs go to the console |
| `CLOUDWATCH_AWS_REGION` | `us-east-1` | |
| `LOG_BATCH_SIZE` | `256` | events per request |
| `BATCH_TIMEOUT` | `1` (seconds) | send a partial batch after this long |

If the log group or stream is deleted while the service runs, the next batch recreates it.

## Delivery semantics

- Lines from one thread are written in the order they were logged.
- Nothing blocks the caller: when the queue is full, new lines are dropped and counted.
- File and console output are flushed every `LOG_FLUSH_INTERVAL_MS`; a crash can lose at most
  that window plus what is queued. Call `shutdown_logs` on a clean exit.
- A panic is logged as an Error line and the panicking thread waits up to 200 ms for it to be
  written and flushed, then the previously installed panic hook runs (by default the usual
  stderr message and backtrace). This applies to every panic, including ones that are later
  caught (Tokio tasks, `catch_unwind`); usually the wait is under 50 ms. Panics on the logger's
  own threads do not wait.
- After `shutdown_logs` returns, every accepted line is either written or counted as failed,
  including lines accepted while the writer was finishing.
- HTTP and CloudWatch are at-most-once after 3 attempts. Use a durable journal or outbox, not a
  logger, for audit or business events that must never be lost.

## Migrating from 0.4.x

- `LogStats` has a new field, `io_errors`; code that builds or destructures `LogStats`
  exhaustively must add it.
- With HTTP/CloudWatch, `written` now counts delivered lines; lines still undelivered at the
  `shutdown_logs` deadline are counted in `failed` (they were not counted at all before).
- Basic auth over plain `http` to a non-local host is refused unless
  `LOG_HTTP_ALLOW_INSECURE_AUTH=true` (it was only a warning).
- The panic hook no longer replaces an existing hook and no longer prints its own `PANIC at`
  line; the previous hook (by default Rust's) prints the panic.
- A second `initialize_logs()` keeps a filter set with `set_filter` instead of resetting it.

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
