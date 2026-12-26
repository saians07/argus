#[doc(hidden)]
pub use tracing;

use tracing_subscriber::{
    EnvFilter,
    fmt::{format, layer, time},
    layer::SubscriberExt,
    registry,
    util::SubscriberInitExt,
};

struct LocalTimer;

impl time::FormatTime for LocalTimer {
    fn format_time(&self, w: &mut format::Writer<'_>) -> std::fmt::Result {
        write!(w, "{}", jiff::ZonedDateTime::now().strftime("%H:%M:%S%.3f"))
    }
}

fn create_query(query: &str) -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| query.into())
}

pub fn start_tracing(query: &str) {
    let _ = registry()
        .with(create_query(query))
        .with(
            layer()
                .with_target(true)
                .with_thread_ids(true)
                .with_timer(LocalTimer)
                .with_test_writer()
                .compact(),
        )
        .try_init();
}

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => {
        $crate::tracing::info!("{}", format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        $crate::tracing::warn!("{}", format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => {
        $crate::tracing::debug!("{}", format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => {
        $crate::tracing::error!("{}", format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_info_with_ids {
    ($request_id:expr, $($arg:tt)*) => {
        let short_id = &$request_id.as_str()[..8];
        $crate::tracing::info!("[{}] {}", short_id, format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_warning_with_ids {
    ($request_id:expr, $($arg:tt)*) => {
        let short_id = &$request_id.as_str()[..8];
        $crate::tracing::warn!("[{}] {}", short_id, format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_debug_with_ids {
    ($request_id:expr, $($arg:tt)*) => {
        let short_id = &$request_id.as_str()[..8];
        $crate::tracing::debug!("[{}] {}", short_id, format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_error_with_ids {
    ($request_id:expr, $($arg:tt)*) => {
        let short_id = &$request_id.as_str()[..8];
        $crate::tracing::error!("[{}] {}", short_id, format!($($arg)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_is_local_time_with_milliseconds() {
        let mut out = String::new();
        time::FormatTime::format_time(&LocalTimer, &mut format::Writer::new(&mut out)).unwrap();
        let shape: String = out.chars().map(|c| if c.is_ascii_digit() { '0' } else { c }).collect();
        assert_eq!(shape, "00:00:00.000", "{out}");
    }

    #[test]
    fn check_query() {
        let query = "exter_app=info";
        let res = create_query(query).to_string();
        assert_eq!(res, "exter_app=info".to_string())
    }
}
