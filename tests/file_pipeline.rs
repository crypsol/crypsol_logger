//! End-to-end through the real writer thread into files. One process, one logger, so the
//! steps run in sequence inside a single test.
#![cfg(feature = "file")]

use std::cell::Cell;
use std::fs;
use std::path::Path;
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
    }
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

    log_custom!(Level::Warn, "../../escape", "custom stream"; "k" => "v");
    log::info!(target: "some_dependency", "from the log crate");
    log!(Level::Error, "last line before shutdown");

    let stats = logs::shutdown_logs(Duration::from_secs(5));
    assert_eq!(stats.dropped, 0);
    assert_eq!(stats.failed, 0);
    assert_eq!(stats.written, stats.accepted);

    let root = dir.path().join("pipeline");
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
