//! Credentials are never sent over plain http to a non-local host by default: the HTTP
//! exporter refuses to start and lines go to the console instead.
#![cfg(feature = "http")]

use std::time::Duration;

use crypsol_logger::{Level, log, logs};

#[test]
fn refuses_basic_auth_over_plain_http() {
    unsafe {
        std::env::set_var("LOG_TO_HTTP", "true");
        std::env::set_var(
            "LOG_HTTP_ENDPOINT",
            "http://localhost.example.invalid/loki/api/v1/push",
        );
        std::env::set_var("LOG_HTTP_AUTH_USER", "user");
        std::env::set_var("LOG_HTTP_AUTH_TOKEN", "secret");
        std::env::remove_var("LOG_HTTP_ALLOW_INSECURE_AUTH");
        std::env::set_var("RUST_LOG", "info");
    }
    logs::initialize_logs();
    log!(Level::Info, "stays on this machine");

    let stats = logs::shutdown_logs(Duration::from_secs(5));
    assert_eq!(stats.failed, 0, "{stats:?}");
    assert_eq!(
        stats.written, 1,
        "written by the console fallback: {stats:?}"
    );
}
