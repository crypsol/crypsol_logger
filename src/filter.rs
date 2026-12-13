//! `RUST_LOG`-style filtering that can be replaced at runtime.
//!
//! The common case costs one relaxed atomic load: levels above `log::max_level()` return
//! immediately. Only enabled levels consult the directive list (per-crate filters).

use std::sync::RwLock;

use env_filter::{Builder, Filter};
use log::{Level, Metadata};

static FILTER: RwLock<Option<Filter>> = RwLock::new(None);

fn build(spec: &str) -> Result<Filter, String> {
    let mut builder = Builder::new();
    builder.try_parse(spec).map_err(|e| e.to_string())?;
    Ok(builder.build())
}

/// Installs the filter from `RUST_LOG` (only errors when unset or invalid).
pub fn install_from_env() {
    let spec = std::env::var("RUST_LOG").unwrap_or_default();
    let filter = build(&spec).unwrap_or_else(|_| {
        // An invalid RUST_LOG must not silence errors; fall back to the error level.
        let mut builder = Builder::new();
        builder.filter_level(log::LevelFilter::Error);
        builder.build()
    });
    apply(filter);
}

/// Replaces the active filter, e.g. `set("warn,my_service=debug")`, without a restart.
pub fn set(spec: &str) -> Result<(), String> {
    apply(build(spec)?);
    Ok(())
}

fn apply(filter: Filter) {
    log::set_max_level(filter.filter());
    *FILTER
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(filter);
}

#[inline]
pub fn enabled(level: Level, target: &str) -> bool {
    if level > log::max_level() {
        return false;
    }
    let guard = FILTER
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.as_ref().is_some_and(|filter| {
        filter.enabled(&Metadata::builder().level(level).target(target).build())
    })
}
