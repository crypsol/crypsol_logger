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

/// One accepted log line, timestamped on the calling thread.
pub struct Record {
    pub level: Level,
    pub stream: Option<String>,
    pub message: String,
    pub file: &'static str,
    pub line: u32,
    pub at: SystemTime,
}

/// Counters since start. `accepted = written + dropped_by_backend + in flight`; lines refused
/// because the queue was full are only in `dropped`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogStats {
    pub accepted: u64,
    pub written: u64,
    pub dropped: u64,
    pub failed: u64,
}

enum Control {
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
    accepted: AtomicU64,
    written: AtomicU64,
    dropped: AtomicU64,
    failed: AtomicU64,
    writer: Mutex<Option<JoinHandle<()>>>,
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
    let (records, rx) = sync_channel(settings.queue_capacity);
    let (control, control_rx) = sync_channel(1);
    let shared = Shared {
        records,
        control,
        queued: AtomicUsize::new(0),
        capacity: settings.queue_capacity,
        accepted: AtomicU64::new(0),
        written: AtomicU64::new(0),
        dropped: AtomicU64::new(0),
        failed: AtomicU64::new(0),
        writer: Mutex::new(None),
    };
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
pub fn has_capacity() -> bool {
    match PIPELINE.get() {
        Some(p) if p.queued.load(Ordering::Relaxed) < p.capacity => true,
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
        message,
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

pub fn stats() -> LogStats {
    PIPELINE
        .get()
        .map(|p| LogStats {
            accepted: p.accepted.load(Ordering::Relaxed),
            written: p.written.load(Ordering::Relaxed),
            dropped: p.dropped.load(Ordering::Relaxed),
            failed: p.failed.load(Ordering::Relaxed),
        })
        .unwrap_or_default()
}

/// Drains what is queued, flushes the backend and joins the writer, all within `timeout`.
/// Lines logged after this call are not written.
pub fn shutdown(timeout: Duration) -> LogStats {
    let Some(p) = PIPELINE.get() else {
        return LogStats::default();
    };
    let deadline = Instant::now() + timeout;
    let (reply, done) = sync_channel(1);
    if p.control
        .try_send(Control::Shutdown { reply, deadline })
        .is_ok()
        && done.recv_timeout(timeout).is_ok()
    {
        let handle = p
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
    stats()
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
        match rx.recv_timeout(settings.flush_interval) {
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
        if let Ok(Control::Shutdown { reply, deadline }) = control_rx.try_recv() {
            while Instant::now() < deadline {
                match rx.try_recv() {
                    Ok(record) => writer.write(&record),
                    Err(_) => break,
                }
            }
            writer.report_drops();
            writer.finish(deadline);
            let _ = reply.send(());
            return;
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
        let ok = self.write_record(record);
        if let Some(p) = shared() {
            if ok {
                p.written.fetch_add(1, Ordering::Relaxed);
            } else {
                p.failed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn write_record(&mut self, record: &Record) -> bool {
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
            Output::Console(out) => writeln!(
                out,
                "[{}] {} - {}{location}",
                timestamp.format("%Y-%m-%d %H:%M:%S%.3f"),
                colored_level(record.level),
                record.message
            )
            .is_ok(),
            Output::File(sink) => {
                let line = format!(
                    "[{}] {} - {}{location}\n",
                    timestamp.format("%Y-%m-%d %H:%M:%S%.3f"),
                    record.level,
                    record.message
                );
                let date = timestamp.format("%Y-%m-%d").to_string();
                match sink.write(&stream, &date, line.as_bytes()) {
                    Ok(()) => true,
                    Err(e) => {
                        self.diagnose(&format!("file write failed: {e}"));
                        false
                    }
                }
            }
            #[cfg(feature = "http")]
            Output::Http(exporter) => exporter.send(crate::http_backend::HttpLogItem {
                level: record.level.as_str().to_lowercase(),
                message: format!("{} - {}{location}", record.level, record.message),
                stream,
                timestamp_ns: timestamp.timestamp_nanos_opt().unwrap_or(0),
            }),
            #[cfg(feature = "cloudwatch")]
            Output::CloudWatch(exporter) => exporter.send(crate::cloudwatch::CloudWatchItem {
                stream: format!("{}-{stream}", timestamp.format("%Y-%m-%d")),
                message: format!("{} - {}{location}", record.level, record.message),
                timestamp_ms: timestamp.timestamp_millis(),
            }),
        }
    }

    /// Console output is flushed as soon as the queue is empty, so interactive use sees lines
    /// immediately while bursts are written in large chunks.
    fn end_of_batch(&mut self) {
        if let Output::Console(out) = &mut self.output {
            let _ = out.flush();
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
            self.diagnose(&format!("flush failed: {e}"));
        }
    }

    fn cleanup(&mut self) {
        if let Output::File(sink) = &mut self.output
            && let Err(e) = sink.cleanup(SystemTime::now())
        {
            self.diagnose(&format!("retention cleanup failed: {e}"));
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
        let _ = self.write_record(&record);
        self.end_of_batch();
    }

    /// Writer-thread diagnostics go to stderr, at most once per interval.
    fn diagnose(&mut self, problem: &str) {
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
        match self.output {
            Output::Console(mut out) => {
                let _ = out.flush();
            }
            Output::File(mut sink) => {
                if let Err(e) = sink.flush() {
                    eprintln!("crypsol_logger: final flush failed: {e}");
                }
            }
            #[cfg(feature = "http")]
            Output::Http(exporter) => record_export_failures(exporter.shutdown(deadline)),
            #[cfg(feature = "cloudwatch")]
            Output::CloudWatch(exporter) => record_export_failures(exporter.shutdown(deadline)),
        }
    }
}

#[cfg(any(feature = "http", feature = "cloudwatch"))]
fn record_export_failures(failed: u64) {
    if let Some(p) = shared() {
        p.failed.fetch_add(failed, Ordering::Relaxed);
    }
}
