//! Local IPC rendezvous with the interactive OS user who owns the Codex login.
use crate::codex_cli::CliStatus;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Mutex, time::Duration};
use tokio::sync::oneshot;

#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub enum Job {
    Scan {
        cli: crate::codex_cli::CliKind,
    },
    Start {
        selection: String,
        cli: crate::codex_cli::CliKind,
    },
}
#[derive(Serialize, Deserialize)]
#[allow(missing_docs)]
pub enum Outcome {
    Scanned(Vec<(String, CliStatus)>),
    Started { address: String, key: String },
}
#[derive(Serialize, Deserialize)]
#[allow(missing_docs)]
pub enum Message {
    Poll,
    Complete {
        ticket: u64,
        result: Result<Outcome, String>,
    },
}
type Pending = (Option<Job>, oneshot::Sender<Result<Outcome, String>>);
#[derive(Default)]
pub(crate) struct Broker(Mutex<BTreeMap<u64, Pending>>);
impl Broker {
    pub(crate) async fn request(&self, job: Job) -> Result<Outcome, String> {
        let ticket = rand::random();
        let (send, recv) = oneshot::channel();
        {
            let mut queue = self.0.lock().map_err(|_| "CLI discovery unavailable")?;
            queue.retain(|_, (_, tx)| !tx.is_closed());
            if queue.len() >= 8 {
                return Err("CLI discovery is busy".into());
            }
            queue.insert(ticket, (Some(job), send));
        }
        let result = tokio::time::timeout(Duration::from_secs(30), recv).await;
        self.0
            .lock()
            .map_err(|_| "CLI discovery unavailable")?
            .remove(&ticket);
        result
            .map_err(|_| "Run tsng ai workers (or open Tsunagi tray) as the CLI login owner on the serving device")?
            .map_err(|_| "CLI discovery stopped")?
    }
    pub(crate) fn message(&self, msg: Message) -> Result<Option<(u64, Job)>, String> {
        let mut queue = self.0.lock().map_err(|_| "CLI discovery unavailable")?;
        match msg {
            Message::Poll => Ok(queue.iter_mut().find_map(|(id, (job, tx))| {
                if tx.is_closed() {
                    None
                } else {
                    job.take().map(|j| (*id, j))
                }
            })),
            Message::Complete { ticket, result } => {
                let (_, tx) = queue.remove(&ticket).ok_or("Discovery request expired")?;
                tx.send(result)
                    .map_err(|_| "Discovery client disconnected")?;
                Ok(None)
            }
        }
    }
}
