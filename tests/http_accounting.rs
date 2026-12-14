//! `written` counts only lines the endpoint accepted, and lines still undelivered at the
//! shutdown deadline count as failed.
#![cfg(feature = "http")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use crypsol_logger::{Level, log, logs};

#[test]
fn counts_delivery_not_hand_off() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for (n, stream) in listener.incoming().enumerate() {
            let mut stream = stream.expect("conn");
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
            if n == 0 {
                stream
                    .write_all(
                        b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    )
                    .expect("respond");
            } else {
                // Never answered: the exporter is still waiting at the shutdown deadline.
                held.push(stream);
            }
        }
    });

    unsafe {
        std::env::set_var("LOG_TO_HTTP", "true");
        std::env::set_var(
            "LOG_HTTP_ENDPOINT",
            format!("http://127.0.0.1:{port}/loki/api/v1/push"),
        );
        std::env::set_var("LOG_HTTP_BATCH_INTERVAL_MS", "50");
        std::env::set_var("RUST_LOG", "info");
    }
    logs::initialize_logs();

    log!(Level::Error, "rejected by the endpoint");
    let started = Instant::now();
    while logs::stats().failed == 0 && started.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(10));
    }
    let stats = logs::stats();
    assert_eq!((stats.written, stats.failed), (0, 1), "{stats:?}");

    log!(Level::Error, "never answered");
    let stats = logs::shutdown_logs(Duration::from_millis(300));
    assert_eq!(stats.accepted, 2, "{stats:?}");
    assert_eq!(stats.written, 0, "{stats:?}");
    assert_eq!(stats.failed, 2, "{stats:?}");
}
