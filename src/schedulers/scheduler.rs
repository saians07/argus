use std::str::FromStr;

use apalis::prelude::{Monitor, WorkerBuilder};
use apalis_cron::{CronScheduler, Tick};
use jiff_cron::{Schedule, jiff::tz::TimeZone};

use crate::errors::error::ArgusErr;

#[async_trait::async_trait]
pub trait Worker: Clone + Send + Sync + 'static {
    async fn execute(&self) -> Result<(), ArgusErr>;
    /// Ekspresi cron 6 atau 7 field: `detik menit jam tanggal bulan hari [tahun]`, dalam UTC.
    /// Hari: 1 = Minggu sampai 7 = Sabtu, atau `Sun`..`Sat`.
    fn get_schedule(&self) -> Box<str>;
}

pub struct Supervisor {
    monitor: Monitor,
}

impl Supervisor {
    pub fn new() -> Self {
        Self {
            monitor: Monitor::new(),
        }
    }

    pub fn activate_worker<T: Worker>(&mut self, worker: T) -> Result<(), ArgusErr> {
        let schedule = Schedule::from_str(&worker.get_schedule())
            .map_err(|e| ArgusErr::operation("Failed to get schedule", e))?;
        let monitor = std::mem::take(&mut self.monitor);
        self.monitor = monitor.register(move |_restarts| {
            let w = worker.clone();
            WorkerBuilder::new(std::any::type_name::<T>())
                .backend(CronScheduler::new(schedule.clone()).with_timezone(TimeZone::UTC))
                .build(move |_tick: Tick<TimeZone>| {
                    let w = w.clone();
                    async move { w.execute().await }
                })
        });
        Ok(())
    }

    pub async fn start(self) -> Result<(), ArgusErr> {
        self.monitor
            .run()
            .await
            .map_err(|e| ArgusErr::operation("Failed to run the monitoring.", e))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicU32, Ordering},
        },
        time::Duration,
    };

    use super::*;

    #[derive(Clone)]
    struct Counter {
        schedule: &'static str,
        runs: Arc<AtomicU32>,
    }

    #[async_trait::async_trait]
    impl Worker for Counter {
        async fn execute(&self) -> Result<(), ArgusErr> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn get_schedule(&self) -> Box<str> {
            self.schedule.into()
        }
    }

    fn counter(schedule: &'static str) -> Counter {
        Counter { schedule, runs: Arc::default() }
    }

    #[tokio::test]
    async fn worker_runs_on_schedule() {
        let (every_second, never) = (counter("* * * * * *"), counter("0 0 0 1 1 * 2099"));
        let mut s = Supervisor::new();
        s.activate_worker(every_second.clone()).unwrap();
        s.activate_worker(never.clone()).unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(3500), s.start()).await;
        let runs = every_second.runs.load(Ordering::SeqCst);
        assert!((2..=4).contains(&runs), "{runs}");
        assert_eq!(never.runs.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn invalid_schedule_is_rejected_at_activation() {
        for bad in ["", "abc", "* * * * *", "0 0 24 * * *", "0 0 0 * * 0"] {
            let err = Supervisor::new().activate_worker(counter(bad)).unwrap_err();
            assert_eq!(err.error_code(), 501, "{bad:?}");
        }
    }

    /// Arti ekspresi yang sudah dipakai konsumen tidak boleh bergeser saat pustaka cron diganti.
    #[test]
    fn schedule_semantics_are_pinned() {
        let next = |expr: &str| {
            let from = "2026-12-26T10:00:00Z".parse::<jiff_cron::jiff::Timestamp>().unwrap();
            let s = Schedule::from_str(expr).unwrap();
            s.after(from.to_zoned(TimeZone::UTC)).next().unwrap().timestamp().to_string()
        };
        assert_eq!(next("0 0 * * * *"), "2026-12-26T11:00:00Z");
        assert_eq!(next("0 30 9 * * 1"), "2026-12-27T09:30:00Z"); // 1 = Minggu
        assert_eq!(next("0 30 9 * * Mon-Fri"), "2026-12-28T09:30:00Z");
        assert_eq!(next("*/15 * * * * *"), "2026-12-26T10:00:15Z");
        assert_eq!(next("@daily"), "2026-12-27T00:00:00Z");
    }
}
