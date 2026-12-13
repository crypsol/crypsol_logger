//! A tiny queue under a burst from several threads: callers never block, nothing is torn,
//! and every line is accounted for as written or dropped.
#![cfg(feature = "file")]

use std::time::{Duration, Instant};

use crypsol_logger::{Level, log, logs};

#[test]
fn bursts_drop_instead_of_blocking() {
    let dir = tempfile::tempdir().expect("tmp");
    unsafe {
        std::env::set_var("LOG_TO_FILE", "true");
        std::env::set_var("LOG_FILE_DIR", dir.path());
        std::env::set_var("LOG_GROUP", "burst");
        std::env::set_var("RUST_LOG", "info");
        std::env::set_var("LOG_QUEUE_CAPACITY", "16");
    }
    logs::initialize_logs();

    const THREADS: usize = 8;
    const PER_THREAD: usize = 50_000;
    let started = Instant::now();
    let workers: Vec<_> = (0..THREADS)
        .map(|t| {
            std::thread::spawn(move || {
                let mut slowest = Duration::ZERO;
                for i in 0..PER_THREAD {
                    let before = Instant::now();
                    log!(Level::Info, "burst"; "thread" => t, "seq" => i);
                    slowest = slowest.max(before.elapsed());
                }
                slowest
            })
        })
        .collect();
    let slowest = workers
        .into_iter()
        .map(|w| w.join().expect("thread"))
        .max()
        .unwrap_or_default();
    let elapsed = started.elapsed();

    let stats = logs::shutdown_logs(Duration::from_secs(10));
    let attempted = (THREADS * PER_THREAD) as u64;
    assert!(
        stats.dropped > 0,
        "a 16-slot queue must overflow under this burst"
    );
    assert_eq!(stats.accepted + stats.dropped, attempted, "{stats:?}");
    assert_eq!(stats.written, stats.accepted);
    assert!(
        slowest < Duration::from_millis(50),
        "a log! call took {slowest:?}"
    );

    let mut lines = 0u64;
    for entry in std::fs::read_dir(dir.path().join("burst")).expect("dir") {
        for line in std::fs::read_to_string(entry.expect("entry").path())
            .expect("read")
            .lines()
        {
            let json = &line[line.find('{').expect("json start")..];
            serde_json::from_str::<serde_json::Value>(json).expect("no torn lines");
            lines += 1;
        }
    }
    // Every accepted line plus the writer's "log lines lost" reports.
    assert!(
        lines >= stats.written,
        "lines {lines} < written {}",
        stats.written
    );
    eprintln!("burst: {attempted} attempted in {elapsed:?}, {stats:?}, slowest call {slowest:?}");
}
