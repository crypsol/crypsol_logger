//! End-to-end through the real writer thread into files. One process, one logger, so the
//! steps run in sequence inside a single test.
#![cfg(feature = "file")]

use std::cell::Cell;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crypsol_logger::{Level, log, log_custom, logs};

fn read_all(dir: &Path) -> String {
    let mut out = String::new();
    let mut paths: Vec<_> = fs::read_dir(dir)
        .expect("dir")
        .map(|e| e.expect("entry").path())
        .collect();
    paths.sort();
    for path in paths {
        out.push_str(&fs::read_to_string(path).expect("read"));
    }
    out
}

#[test]
fn file_pipeline_end_to_end() {
    let dir = tempfile::tempdir().expect("tmp");
    unsafe {
        std::env::set_var("LOG_TO_FILE", "true");
        std::env::set_var("LOG_FILE_DIR", dir.path());
        std::env::set_var("LOG_GROUP", "pipeline");
        std::env::set_var("RUST_LOG", "info");
        // Only an explicit flush (panic) or shutdown writes the files during this test.
        std::env::set_var("LOG_FLUSH_INTERVAL_MS", "60000");
        std::env::set_var("LOG_MAX_MESSAGE_BYTES", "256");
    }
    let chained = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&chained);
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        seen.store(true, Ordering::Relaxed);
        default_hook(info);
    }));
    logs::initialize_logs();
    logs::initialize_logs();

    for i in 0..2000 {
        log!(Level::Info, "ordered"; "seq" => i);
    }

    let evaluated = Cell::new(0);
    let expensive = || {
        evaluated.set(evaluated.get() + 1);
        "value"
    };
    log!(Level::Debug, "hidden"; "field" => expensive());
    assert_eq!(
        evaluated.get(),
        0,
        "disabled levels must not evaluate fields"
    );

    logs::set_filter("debug").expect("filter");
    log!(Level::Debug, "visible"; "field" => expensive());
    assert_eq!(evaluated.get(), 1);
    assert!(logs::set_filter("not a valid=filter=spec").is_err());
    logs::initialize_logs();
    assert!(
        logs::is_level_enabled(Level::Debug, module_path!()),
        "a second initialize_logs keeps the runtime filter"
    );

    log!(Level::Info, "first\nFORGED line {}", 1);
    log_custom!(Level::Info, "Plain", "a\r\nFORGED too");
    log!(Level::Info, "{}", "\u{e9}".repeat(500));

    let root = dir.path().join("pipeline");
    std::thread::spawn(|| panic!("boom"))
        .join()
        .expect_err("thread panicked");
    assert!(
        chained.load(Ordering::Relaxed),
        "the previous hook still runs"
    );
    assert!(
        read_all(&root).contains("panic: boom"),
        "the panic hook flushes before returning"
    );

    log_custom!(Level::Warn, "../../escape", "custom stream"; "k" => "v");
    log::info!(target: "some_dependency", "from the log crate");
    log!(Level::Error, "last line before shutdown");

    let stats = logs::shutdown_logs(Duration::from_secs(5));
    assert_eq!(stats.dropped, 0);
    assert_eq!(stats.failed, 0);
    assert_eq!(stats.io_errors, 0);
    assert_eq!(stats.written, stats.accepted);

    let text = read_all(&root);
    let seqs: Vec<u64> = text
        .lines()
        .filter(|l| l.contains("\"message\":\"ordered\""))
        .map(|l| {
            let json = &l[l.find('{').expect("json")..];
            serde_json::from_str::<serde_json::Value>(json).expect("valid json")["seq"]
                .as_str()
                .expect("seq")
                .parse()
                .expect("number")
        })
        .collect();
    assert_eq!(
        seqs,
        (0..2000).collect::<Vec<u64>>(),
        "lines from one thread keep their order"
    );
    assert!(text.contains("\"message\":\"visible\""));
    assert!(!text.contains("\"message\":\"hidden\""));
    assert!(text.contains("\"target\":\"some_dependency\""));
    assert!(
        text.contains("last line before shutdown"),
        "shutdown must flush the tail"
    );
    assert!(text.contains("first\\nFORGED line 1"));
    assert!(text.contains("a\\r\\nFORGED too"));
    assert!(
        text.lines().all(|l| l.starts_with('[')),
        "every line is a log record, none forged"
    );
    let long = text
        .lines()
        .find(|l| l.contains('\u{e9}'))
        .expect("long line");
    let message = &long[long.find(" - ").expect("separator") + 3..];
    assert_eq!(message, format!("{}...[truncated]", "\u{e9}".repeat(128)));

    let names: Vec<String> = fs::read_dir(&root)
        .expect("dir")
        .map(|e| e.expect("entry").file_name().into_string().expect("utf8"))
        .collect();
    assert!(
        names.iter().any(|n| n.ends_with("-______escape.log")),
        "custom stream stays inside the directory: {names:?}"
    );
    assert!(names.iter().all(|n| n.ends_with(".log")));
}
