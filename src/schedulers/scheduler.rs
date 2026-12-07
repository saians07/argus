use std::error::Error;
use std::str::FromStr;

use apalis::prelude::{Monitor, WorkerBuilder};
use apalis_cron::{CronScheduler, Tick};
use cron::Schedule;

type DynError = Box<dyn Error + Send + Sync>;

#[async_trait::async_trait]
pub trait Worker: Clone + Send + Sync + 'static {
    async fn execute(&self) -> Result<(), DynError>;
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

    pub fn activate_worker<T: Worker>(&mut self, worker: T) {
        let schedule = Schedule::from_str(&worker.get_schedule())
            .expect("invalid cron expression");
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
    }

    pub async fn start(self) {
        self.monitor.run().await.unwrap();
    }
}
