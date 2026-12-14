//! Lines accepted while the writer waits on a slow exporter during shutdown are counted, so
//! `accepted = written + failed` holds once `shutdown_logs` returns.
#![cfg(feature = "http")]

use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crypsol_logger::{Level, log, logs};

#[test]
fn lines_logged_during_shutdown_are_accounted_for() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming() {
            let stream = stream.expect("conn");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).expect("header");
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().expect("length");
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).expect("body");
            // Never answered, so the writer's shutdown waits on the exporter until the deadline.
            held.push(stream);
        }
    });

    unsafe {
        std::env::set_var("LOG_TO_HTTP", "true");
        std::env::set_var(
            "LOG_HTTP_ENDPOINT",
            format!("http://127.0.0.1:{port}/loki/api/v1/push"),
        );
        std::env::set_var("LOG_HTTP_BATCH_INTERVAL_MS", "20");
        std::env::set_var("RUST_LOG", "info");
    }
    logs::initialize_logs();
    log!(Level::Info, "before shutdown");

    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let producer = std::thread::spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            log!(Level::Info, "logged while shutting down");
            std::thread::sleep(Duration::from_millis(1));
        }
    });

    let stats = logs::shutdown_logs(Duration::from_millis(400));
    stop.store(true, Ordering::Relaxed);
    producer.join().expect("producer");

    assert!(stats.accepted > 1, "{stats:?}");
    assert_eq!(
        stats.accepted,
        stats.written + stats.failed,
        "every accepted line is written or failed: {stats:?}"
    );
}
