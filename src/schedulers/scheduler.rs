use std::str::FromStr;

use apalis::prelude::{Monitor, WorkerBuilder};
use apalis_cron::{CronScheduler, Tick};
use cron::Schedule;

use crate::errors::error::ArgusErr;

#[async_trait::async_trait]
pub trait Worker: Clone + Send + Sync + 'static {
    async fn execute(&self) -> Result<(), ArgusErr>;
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
                .backend(CronScheduler::new(schedule.clone()))
                .build(move |_tick: Tick| {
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
