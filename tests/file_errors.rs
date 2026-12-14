//! File I/O failures are visible in the statistics, not only on stderr.
#![cfg(feature = "file")]

use std::time::Duration;

use crypsol_logger::{Level, log, logs};

#[test]
fn write_failures_count_as_io_errors() {
    // A regular file where the log directory should be: every open fails.
    let not_a_dir = tempfile::NamedTempFile::new().expect("tmp");
    unsafe {
        std::env::set_var("LOG_TO_FILE", "true");
        std::env::set_var("LOG_FILE_DIR", not_a_dir.path());
        std::env::set_var("RUST_LOG", "info");
    }
    logs::initialize_logs();
    log!(Level::Error, "cannot be written");

    let stats = logs::shutdown_logs(Duration::from_secs(5));
    assert_eq!((stats.accepted, stats.written, stats.failed), (1, 0, 1));
    assert!(stats.io_errors >= 1, "{stats:?}");
}
