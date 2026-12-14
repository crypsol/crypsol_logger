//! The non-blocking path from `log!` to the backend.
//!
//! Callers never wait and never do I/O: they check the level, check queue space, format, and
//! `try_send` into a bounded channel. One writer thread drains the channel in order and owns
//! the backend (console, file, or an exporter thread for HTTP/CloudWatch). A full queue drops
//! the line and counts it; the writer reports drops periodically.

use std::cell::Cell;
use std::io::{self, BufWriter, Stdout, Write};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use chrono::{DateTime, Utc};
use log::Level;

use crate::config::{Backend, Settings};
use crate::file_sink::{FileSink, RetentionPolicy, safe_stream_name};
use crate::logs::{LogStream, colored_level};

const MAX_DRAIN_BATCH: usize = 4096;
const DIAGNOSTIC_INTERVAL: Duration = Duration::from_secs(10);
// Control requests (flush, shutdown) are only checked between receives; this bounds how long a
// request waits, even with a long flush interval.
const CONTROL_POLL: Duration = Duration::from_millis(50);
const TRUNCATED: &str = "...[truncated]";
// The writer and the caller share the shutdown deadline; past it the writer only settles the
// counters, and waiting this much longer lets the returned stats include them.
const SHUTDOWN_GRACE: Duration = Duration::from_millis(50);

/// One accepted log line, timestamped on the calling thread.
pub struct Record {
    pub level: Level,
    pub stream: Option<String>,
    pub message: String,
    pub file: &'static str,
    pub line: u32,
    pub at: SystemTime,
}

/// Counters since start.
///
/// - `accepted`: lines taken into the queue.
/// - `written`: accepted lines written to the console or a file or, with HTTP/CloudWatch,
///   delivered (the endpoint answered with success).
/// - `dropped`: lines refused because the queue was full (Info, Debug and Trace already at 90%
///   full) or logged after `shutdown_logs`. Never part of `accepted`.
/// - `failed`: accepted lines that were lost: the write or the export failed, or the line was
///   still queued or undelivered when the shutdown deadline passed.
/// - `io_errors`: failed console/file operations (write, rotation, flush, retention). One error
///   can affect many lines or none, so this is not a line count.
///
/// `accepted = written + failed + in flight`, where in flight means queued or handed to an
/// exporter that has not answered yet. A completed `shutdown_logs` leaves nothing in flight.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogStats {
    pub accepted: u64,
    pub written: u64,
    pub dropped: u64,
    pub failed: u64,
    pub io_errors: u64,
}

enum Control {
    Flush {
        reply: SyncSender<()>,
    },
    Shutdown {
        reply: SyncSender<()>,
        deadline: Instant,
    },
}

struct Shared {
    records: SyncSender<Record>,
    control: SyncSender<Control>,
    queued: AtomicUsize,
    capacity: usize,
    info_limit: usize,
    max_message_bytes: usize,
    accepted: AtomicU64,
    written: AtomicU64,
    dropped: AtomicU64,
    failed: AtomicU64,
    io_errors: AtomicU64,
    #[cfg(any(feature = "http", feature = "cloudwatch"))]
    exporting: AtomicU64,
    writer: Mutex<Option<JoinHandle<()>>>,
}

impl Shared {
    fn new(
        capacity: usize,
        max_message_bytes: usize,
    ) -> (Self, Receiver<Record>, Receiver<Control>) {
        let (records, rx) = sync_channel(capacity);
        // Room for several panic flush requests without refusing a shutdown request.
        let (control, control_rx) = sync_channel(16);
        let shared = Self {
            records,
            control,
            queued: AtomicUsize::new(0),
            capacity,
            info_limit: capacity - capacity / 10,
            max_message_bytes,
            accepted: AtomicU64::new(0),
            written: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            io_errors: AtomicU64::new(0),
            #[cfg(any(feature = "http", feature = "cloudwatch"))]
            exporting: AtomicU64::new(0),
            writer: Mutex::new(None),
        };
        (shared, rx, control_rx)
    }

    /// Warn and Error may use the whole queue; the other levels stop at 90% so a flood of them
    /// cannot crowd out the lines that matter most.
    #[inline]
    fn admits(&self, level: Level) -> bool {
        let limit = if level <= Level::Warn {
            self.capacity
        } else {
            self.info_limit
        };
        self.queued.load(Ordering::Relaxed) < limit
    }
}

static PIPELINE: OnceLock<Shared> = OnceLock::new();

thread_local! {
    static LOGGER_THREAD: Cell<bool> = const { Cell::new(false) };
}

/// Marks the current thread as logger-owned so records it emits (for example HTTP client
/// debug logs while exporting) are not fed back into the pipeline.
pub fn mark_logger_thread() {
    LOGGER_THREAD.with(|flag| flag.set(true));
}

pub fn is_logger_thread() -> bool {
    LOGGER_THREAD.with(Cell::get)
}

/// Starts the writer thread once. Returns false if the pipeline was already running.
pub fn start(settings: Settings) -> bool {
    if PIPELINE.get().is_some() {
        return false;
    }
    let (shared, rx, control_rx) = Shared::new(settings.queue_capacity, settings.max_message_bytes);
    if PIPELINE.set(shared).is_err() {
        return false;
    }
    let spawned = std::thread::Builder::new()
        .name("crypsol-logger".into())
        .spawn(move || writer_loop(rx, control_rx, settings));
    match (spawned, PIPELINE.get()) {
        (Ok(handle), Some(shared)) => {
            *shared
                .writer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handle);
            true
        }
        (Err(e), _) => {
            eprintln!("crypsol_logger: cannot start writer thread: {e}");
            false
        }
        (Ok(_), None) => false,
    }
}

/// Called before formatting. False means the line will be dropped (and is counted), so the
/// caller skips the formatting work entirely.
#[inline]
pub fn has_capacity(level: Level) -> bool {
    match PIPELINE.get() {
        Some(p) if p.admits(level) => true,
        Some(p) => {
            p.dropped.fetch_add(1, Ordering::Relaxed);
            false
        }
        None => false,
    }
}

pub fn submit(
    level: Level,
    stream: Option<String>,
    message: String,
    file: &'static str,
    line: u32,
) {
    let Some(p) = PIPELINE.get() else { return };
    p.queued.fetch_add(1, Ordering::Relaxed);
    let record = Record {
        level,
        stream,
        message: bounded(message, p.max_message_bytes),
        file,
        line,
        at: SystemTime::now(),
    };
    match p.records.try_send(record) {
        Ok(()) => {
            p.accepted.fetch_add(1, Ordering::Relaxed);
        }
        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
            p.queued.fetch_sub(1, Ordering::Relaxed);
            p.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Caps the memory of one queued line: longer messages are cut on a character boundary and
/// marked.
fn bounded(mut message: String, max: usize) -> String {
    if message.len() > max {
        let cut = (0..=max)
            .rev()
            .find(|&i| message.is_char_boundary(i))
            .unwrap_or(0);
        message.truncate(cut);
        message.push_str(TRUNCATED);
        // `truncate` keeps the allocation; the limit is on memory, not only on length.
        message.shrink_to_fit();
    }
    message
}

/// Exporter threads report every finished batch here. Lines already counted as failed because
/// the shutdown deadline passed are not counted again.
#[cfg(any(feature = "http", feature = "cloudwatch"))]
pub fn record_export(delivered: u64, failed: u64) {
    let Some(p) = PIPELINE.get() else { return };
    let mut current = p.exporting.load(Ordering::Relaxed);
    while let Some(rest) = current.checked_sub(delivered + failed) {
        match p
            .exporting
            .compare_exchange_weak(current, rest, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => {
                p.written.fetch_add(delivered, Ordering::Relaxed);
                p.failed.fetch_add(failed, Ordering::Relaxed);
                return;
            }
            Err(actual) => current = actual,
        }
    }
}

pub fn stats() -> LogStats {
    PIPELINE
        .get()
        .map(|p| LogStats {
            accepted: p.accepted.load(Ordering::Relaxed),
            written: p.written.load(Ordering::Relaxed),
            dropped: p.dropped.load(Ordering::Relaxed),
            failed: p.failed.load(Ordering::Relaxed),
            io_errors: p.io_errors.load(Ordering::Relaxed),
        })
        .unwrap_or_default()
}

/// Asks the writer to write what is queued and flush, waiting at most `timeout`. Goes through
/// the control channel, so it works while the record queue is full.
pub fn flush(timeout: Duration) {
    let Some(p) = PIPELINE.get() else { return };
    let (reply, done) = sync_channel(1);
    if p.control.try_send(Control::Flush { reply }).is_ok() {
        let _ = done.recv_timeout(timeout);
    }
}

/// Drains what is queued, flushes the backend and joins the writer, all within `timeout` (plus
/// up to [`SHUTDOWN_GRACE`]). Lines logged after this call are not written.
pub fn shutdown(timeout: Duration) -> LogStats {
    let Some(p) = PIPELINE.get() else {
        return LogStats::default();
    };
    let deadline = Instant::now() + timeout;
    let (reply, done) = sync_channel(1);
    // Pending panic flush requests can fill the control queue; keep trying until the deadline
    // instead of returning without draining.
    let mut request = Control::Shutdown { reply, deadline };
    loop {
        match p.control.try_send(request) {
            Ok(()) => break,
            Err(TrySendError::Full(back)) if Instant::now() < deadline => {
                request = back;
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return stats(),
        }
    }
    if done.recv_timeout(timeout + SHUTDOWN_GRACE).is_ok() {
        let handle = p
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
            settle_after_writer_exit(p);
        }
    }
    stats()
}

/// Once the writer has exited nothing can still write or deliver a line, so every accepted line
/// that is neither written nor failed (for example accepted while the writer waited on an
/// exporter) is lost and is counted as failed. This keeps `accepted = written + failed`.
fn settle_after_writer_exit(p: &Shared) {
    let accepted = p.accepted.load(Ordering::Relaxed);
    let settled = p.written.load(Ordering::Relaxed) + p.failed.load(Ordering::Relaxed);
    if accepted > settled {
        p.failed.fetch_add(accepted - settled, Ordering::Relaxed);
    }
}

enum Output {
    Console(BufWriter<Stdout>),
    File(FileSink),
    #[cfg(feature = "http")]
    Http(crate::http_backend::Exporter),
    #[cfg(feature = "cloudwatch")]
    CloudWatch(crate::cloudwatch::Exporter),
}

struct Writer {
    output: Output,
    show_location: bool,
    last_diagnostic: Option<Instant>,
    reported_drops: u64,
    reported_failures: u64,
}

fn shared() -> Option<&'static Shared> {
    PIPELINE.get()
}

fn writer_loop(rx: Receiver<Record>, control_rx: Receiver<Control>, settings: Settings) {
    mark_logger_thread();
    let mut writer = Writer::new(&settings);
    let mut last_flush = Instant::now();
    let mut last_cleanup = Instant::now();
    let mut last_drop_report = Instant::now();

    loop {
        match rx.recv_timeout(settings.flush_interval.min(CONTROL_POLL)) {
            Ok(record) => {
                writer.write(&record);
                for record in rx.try_iter().take(MAX_DRAIN_BATCH) {
                    writer.write(&record);
                }
                writer.end_of_batch();
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if last_flush.elapsed() >= settings.flush_interval {
            writer.flush();
            last_flush = Instant::now();
        }
        if last_drop_report.elapsed() >= Duration::from_secs(1) {
            writer.report_drops();
            last_drop_report = Instant::now();
        }
        if last_cleanup.elapsed() >= settings.cleanup_interval {
            writer.cleanup();
            last_cleanup = Instant::now();
        }
        for control in control_rx.try_iter() {
            match control {
                Control::Flush { reply } => {
                    // Everything queued before the request (e.g. a panic record) goes first.
                    for record in rx.try_iter().take(settings.queue_capacity) {
                        writer.write(&record);
                    }
                    writer.flush();
                    last_flush = Instant::now();
                    let _ = reply.send(());
                }
                Control::Shutdown { reply, deadline } => {
                    while Instant::now() < deadline {
                        match rx.try_recv() {
                            Ok(record) => writer.write(&record),
                            Err(_) => break,
                        }
                    }
                    let late = rx.try_iter().take(settings.queue_capacity).count();
                    if let Some(p) = shared() {
                        p.queued.fetch_sub(late, Ordering::Relaxed);
                        p.failed.fetch_add(late as u64, Ordering::Relaxed);
                    }
                    writer.report_drops();
                    writer.finish(deadline);
                    let _ = reply.send(());
                    return;
                }
            }
        }
    }
    writer.finish(Instant::now() + Duration::from_secs(2));
}

impl Writer {
    fn new(settings: &Settings) -> Self {
        let output = match settings.backend {
            Backend::File => Output::File(FileSink::new(
                &settings.file_dir,
                &settings.group,
                RetentionPolicy {
                    max_file_bytes: settings.max_file_bytes,
                    retention: settings.retention,
                    retention_bytes: settings.retention_bytes,
                    delete_batch_bytes: settings.delete_batch_bytes,
                    max_open_files: settings.max_open_streams,
                },
            )),
            #[cfg(feature = "http")]
            Backend::Http => match crate::http_backend::Exporter::start(settings.queue_capacity) {
                Ok(exporter) => Output::Http(exporter),
                Err(e) => {
                    eprintln!("crypsol_logger: HTTP exporter unavailable, logging to console: {e}");
                    Output::Console(BufWriter::with_capacity(64 * 1024, io::stdout()))
                }
            },
            #[cfg(feature = "cloudwatch")]
            Backend::CloudWatch => {
                match crate::cloudwatch::Exporter::start(settings.queue_capacity, &settings.group) {
                    Ok(exporter) => Output::CloudWatch(exporter),
                    Err(e) => {
                        eprintln!(
                            "crypsol_logger: CloudWatch exporter unavailable, logging to console: {e}"
                        );
                        Output::Console(BufWriter::with_capacity(64 * 1024, io::stdout()))
                    }
                }
            }
            _ => Output::Console(BufWriter::with_capacity(64 * 1024, io::stdout())),
        };
        Self {
            output,
            show_location: settings.show_location,
            last_diagnostic: None,
            reported_drops: 0,
            reported_failures: 0,
        }
    }

    fn write(&mut self, record: &Record) {
        if let Some(p) = shared() {
            p.queued.fetch_sub(1, Ordering::Relaxed);
        }
        let outcome = self.write_record(record, true);
        if let Some(p) = shared() {
            match outcome {
                Outcome::Written => {
                    p.written.fetch_add(1, Ordering::Relaxed);
                }
                #[cfg(any(feature = "http", feature = "cloudwatch"))]
                Outcome::Exporting => {}
                Outcome::Failed => {
                    p.failed.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// `counted` is false for the writer's own reports, which are not part of the statistics.
    #[cfg_attr(
        not(any(feature = "http", feature = "cloudwatch")),
        allow(unused_variables)
    )]
    fn write_record(&mut self, record: &Record, counted: bool) -> Outcome {
        let timestamp: DateTime<Utc> = record.at.into();
        let location = if self.show_location {
            format!(" (File: {}, Line: {})", record.file, record.line)
        } else {
            String::new()
        };
        let stream = match &record.stream {
            Some(custom) => safe_stream_name(custom),
            None => LogStream::from_level(&record.level).as_str_pub().to_owned(),
        };
        match &mut self.output {
            Output::Console(out) => match writeln!(
                out,
                "[{}] {} - {}{location}",
                timestamp.format("%Y-%m-%d %H:%M:%S%.3f"),
                colored_level(record.level),
                record.message
            ) {
                Ok(()) => Outcome::Written,
                Err(e) => {
                    self.io_error(&format!("console write failed: {e}"));
                    Outcome::Failed
                }
            },
            Output::File(sink) => {
                let line = format!(
                    "[{}] {} - {}{location}\n",
                    timestamp.format("%Y-%m-%d %H:%M:%S%.3f"),
                    record.level,
                    record.message
                );
                let date = timestamp.format("%Y-%m-%d").to_string();
                match sink.write(&stream, &date, line.as_bytes()) {
                    Ok(()) => Outcome::Written,
                    Err(e) => {
                        self.io_error(&format!("file write failed: {e}"));
                        Outcome::Failed
                    }
                }
            }
            #[cfg(feature = "http")]
            Output::Http(exporter) => export(counted, || {
                exporter.send(crate::http_backend::HttpLogItem {
                    level: record.level.as_str().to_lowercase(),
                    message: format!("{} - {}{location}", record.level, record.message),
                    stream,
                    timestamp_ns: timestamp.timestamp_nanos_opt().unwrap_or(0),
                    counted,
                })
            }),
            #[cfg(feature = "cloudwatch")]
            Output::CloudWatch(exporter) => export(counted, || {
                exporter.send(crate::cloudwatch::CloudWatchItem {
                    stream: format!("{}-{stream}", timestamp.format("%Y-%m-%d")),
                    message: format!("{} - {}{location}", record.level, record.message),
                    timestamp_ms: timestamp.timestamp_millis(),
                    counted,
                })
            }),
        }
    }

    /// Console output is flushed as soon as the queue is empty, so interactive use sees lines
    /// immediately while bursts are written in large chunks.
    fn end_of_batch(&mut self) {
        if let Output::Console(out) = &mut self.output
            && let Err(e) = out.flush()
        {
            self.io_error(&format!("console flush failed: {e}"));
        }
    }

    fn flush(&mut self) {
        let result = match &mut self.output {
            Output::Console(out) => out.flush(),
            Output::File(sink) => sink.flush(),
            #[cfg(feature = "http")]
            Output::Http(_) => Ok(()),
            #[cfg(feature = "cloudwatch")]
            Output::CloudWatch(_) => Ok(()),
        };
        if let Err(e) = result {
            self.io_error(&format!("flush failed: {e}"));
        }
    }

    fn cleanup(&mut self) {
        if let Output::File(sink) = &mut self.output
            && let Err(e) = sink.cleanup(SystemTime::now())
        {
            self.io_error(&format!("retention cleanup failed: {e}"));
        }
    }

    /// Writes "dropped N lines" straight to the backend, never through the queue that is full.
    fn report_drops(&mut self) {
        let Some(p) = shared() else { return };
        let dropped = p.dropped.load(Ordering::Relaxed);
        let failed = p.failed.load(Ordering::Relaxed);
        if dropped == self.reported_drops && failed == self.reported_failures {
            return;
        }
        let message = format!(
            r#"{{"component":"crypsol_logger","message":"log lines lost","dropped_queue_full":"{}","failed_backend":"{}"}}"#,
            dropped - self.reported_drops,
            failed - self.reported_failures
        );
        self.reported_drops = dropped;
        self.reported_failures = failed;
        let record = Record {
            level: Level::Warn,
            stream: None,
            message,
            file: file!(),
            line: line!(),
            at: SystemTime::now(),
        };
        let _ = self.write_record(&record, false);
        self.end_of_batch();
    }

    /// Counts a failed console/file operation and reports it on stderr, at most once per
    /// interval.
    fn io_error(&mut self, problem: &str) {
        if let Some(p) = shared() {
            p.io_errors.fetch_add(1, Ordering::Relaxed);
        }
        if self
            .last_diagnostic
            .is_none_or(|at| at.elapsed() >= DIAGNOSTIC_INTERVAL)
        {
            self.last_diagnostic = Some(Instant::now());
            eprintln!("crypsol_logger: {problem}");
        }
    }

    // `deadline` only bounds the exporter threads, which exist only with the http or
    // cloudwatch feature.
    #[cfg_attr(
        not(any(feature = "http", feature = "cloudwatch")),
        allow(unused_variables)
    )]
    fn finish(self, deadline: Instant) {
        let result = match self.output {
            Output::Console(mut out) => out.flush(),
            Output::File(mut sink) => sink.flush(),
            #[cfg(feature = "http")]
            Output::Http(exporter) => {
                exporter.shutdown(deadline);
                abandon_exports();
                Ok(())
            }
            #[cfg(feature = "cloudwatch")]
            Output::CloudWatch(exporter) => {
                exporter.shutdown(deadline);
                abandon_exports();
                Ok(())
            }
        };
        if let Err(e) = result {
            if let Some(p) = shared() {
                p.io_errors.fetch_add(1, Ordering::Relaxed);
            }
            eprintln!("crypsol_logger: final flush failed: {e}");
        }
    }
}

/// What happened to a line handed to the backend.
enum Outcome {
    Written,
    /// Handed to an exporter thread, which reports delivery through [`record_export`].
    #[cfg(any(feature = "http", feature = "cloudwatch"))]
    Exporting,
    Failed,
}

/// Counted lines stay in flight from before the hand-off (the exporter may report before
/// `send` returns) until the exporter reports them delivered or failed.
#[cfg(any(feature = "http", feature = "cloudwatch"))]
fn export(counted: bool, send: impl FnOnce() -> bool) -> Outcome {
    let exporting = shared().filter(|_| counted).map(|p| &p.exporting);
    if let Some(n) = exporting {
        n.fetch_add(1, Ordering::Relaxed);
    }
    if send() {
        return Outcome::Exporting;
    }
    if let Some(n) = exporting {
        n.fetch_sub(1, Ordering::Relaxed);
    }
    Outcome::Failed
}

/// Lines the exporter has not delivered by the shutdown deadline are lost; counting them here
/// makes any later report from the still-running exporter a no-op in [`record_export`].
#[cfg(any(feature = "http", feature = "cloudwatch"))]
fn abandon_exports() {
    if let Some(p) = shared() {
        p.failed
            .fetch_add(p.exporting.swap(0, Ordering::Relaxed), Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_messages_are_cut_on_a_char_boundary() {
        assert_eq!(bounded("short".into(), 8), "short");
        let cut = bounded("\u{e9}".repeat(1000), 5);
        assert_eq!(cut, format!("\u{e9}\u{e9}{TRUNCATED}"));
        assert!(cut.capacity() < 100, "the cut-off part is freed");
        assert_eq!(bounded("\u{e9}".into(), 1), TRUNCATED);
    }

    #[test]
    fn last_tenth_of_the_queue_is_reserved_for_warn_and_error() {
        let (shared, _rx, _control) = Shared::new(100, 1024);
        shared.queued.store(89, Ordering::Relaxed);
        assert!(shared.admits(Level::Info));
        shared.queued.store(90, Ordering::Relaxed);
        assert!(!shared.admits(Level::Info));
        assert!(!shared.admits(Level::Debug));
        assert!(shared.admits(Level::Warn));
        assert!(shared.admits(Level::Error));
        shared.queued.store(100, Ordering::Relaxed);
        assert!(!shared.admits(Level::Error));
    }
}
