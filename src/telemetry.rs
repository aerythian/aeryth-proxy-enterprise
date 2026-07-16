use tracing_subscriber::{fmt, EnvFilter};

/// Initialize logging. Uses `RUST_LOG` (default "info"). Safe to call more than
/// once (subsequent calls are ignored). NEVER logs bodies or secret headers.
pub fn init() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = fmt().with_env_filter(filter).with_target(false).try_init();
}

#[cfg(test)]
mod tests {
    #[test]
    fn init_is_safe_to_call() {
        // Must not panic even if called (test uses try-init internally).
        super::init();
    }
}
