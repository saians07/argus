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

/// Delapan karakter pertama, atau seluruhnya bila lebih pendek. Id sering datang dari header klien, jadi
/// isinya tidak boleh bisa membuat panic.
#[doc(hidden)]
pub fn short_id(id: &str) -> &str {
    id.char_indices().nth(8).map_or(id, |(end, _)| &id[..end])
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
        $crate::tracing::info!("[{}] {}", $crate::logs::log::short_id($request_id.as_str()), format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_warning_with_ids {
    ($request_id:expr, $($arg:tt)*) => {
        $crate::tracing::warn!("[{}] {}", $crate::logs::log::short_id($request_id.as_str()), format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_debug_with_ids {
    ($request_id:expr, $($arg:tt)*) => {
        $crate::tracing::debug!("[{}] {}", $crate::logs::log::short_id($request_id.as_str()), format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_error_with_ids {
    ($request_id:expr, $($arg:tt)*) => {
        $crate::tracing::error!("[{}] {}", $crate::logs::log::short_id($request_id.as_str()), format!($($arg)*))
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
    fn any_request_id_can_be_logged() {
        for (id, want) in [("", ""), ("abc", "abc"), ("a1b2c3d4", "a1b2c3d4"), ("a1b2c3d4e5", "a1b2c3d4"), ("aaaaaaa\u{e9}b", "aaaaaaa\u{e9}")] {
            assert_eq!(short_id(id), want);
            let id = id.to_string();
            crate::log_info_with_ids!(id, "n {}", 1);
            crate::log_warning_with_ids!(id, "n {}", 1);
            crate::log_debug_with_ids!(id, "n {}", 1);
            crate::log_error_with_ids!(id, "n {}", 1);
        }
    }

    #[test]
    fn check_query() {
        let query = "exter_app=info";
        let res = create_query(query).to_string();
        assert_eq!(res, "exter_app=info".to_string())
    }
}
