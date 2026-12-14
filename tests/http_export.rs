//! HTTP backend against a real local endpoint (Loki push format).
#![cfg(feature = "http")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::time::Duration;

use crypsol_logger::{Level, log, logs};

#[test]
fn pushes_batches_to_http_endpoint() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (bodies, received) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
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
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n")
                .expect("respond");
            let _ = bodies.send(String::from_utf8(body).expect("utf8"));
        }
    });

    unsafe {
        std::env::set_var("LOG_TO_HTTP", "true");
        std::env::set_var(
            "LOG_HTTP_ENDPOINT",
            format!("http://127.0.0.1:{port}/loki/api/v1/push"),
        );
        std::env::set_var("LOG_HTTP_BATCH_INTERVAL_MS", "50");
        std::env::set_var("LOG_GROUP", "http-test");
        std::env::set_var("RUST_LOG", "info");
    }
    logs::initialize_logs();
    log!(Level::Info, "exported"; "order_id" => 42);

    let body = received
        .recv_timeout(Duration::from_secs(5))
        .expect("a batch was pushed");
    let json: serde_json::Value = serde_json::from_str(&body).expect("loki json");
    assert_eq!(json["streams"][0]["stream"]["job"], "http-test");
    assert!(
        json["streams"][0]["values"][0][1]
            .as_str()
            .expect("line")
            .contains("\"order_id\":\"42\"")
    );

    let stats = logs::shutdown_logs(Duration::from_secs(5));
    assert_eq!(stats.failed, 0, "{stats:?}");
    assert_eq!(stats.written, stats.accepted, "{stats:?}");
}
