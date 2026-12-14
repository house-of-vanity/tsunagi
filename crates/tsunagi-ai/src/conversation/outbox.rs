use super::*;
use rusqlite::{Connection, OptionalExtension, params};

async fn database<T: Send + 'static>(
    s: &Service,
    f: impl FnOnce(&mut Connection) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let path = s.registry.path.clone();
    tokio::task::spawn_blocking(move || {
        let mut db = Connection::open(path).map_err(db_error)?;
        f(&mut db)
    })
    .await
    .map_err(|_| "Chat outbox worker stopped")?
}
fn db_error(_: rusqlite::Error) -> String {
    "Cannot access the local chat outbox".into()
}
pub(super) async fn enqueue(s: &Service, p: EndpointId, sub: Submission) -> Result<(), String> {
    sub.chat.object()?;
    parse_id(&sub.message)?;
    if sub.text.trim().is_empty()
        || sub.text.len() > tsunagi::config::CHAT_INPUT_BYTES
        || sub.model.len() > 768
        || sub.provider.len() > 64
    {
        return Err("Invalid message or model".into());
    }
    turn::route(&sub.model)?;
    let raw = serde_json::to_string(&sub).map_err(|_| "Invalid turn")?;
    database(s, move |db| {
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_error)?;
        let p = p.to_string();
        let old: Option<String> = tx
            .query_row(
                "SELECT body FROM chat_outbox WHERE profile=? AND message=?",
                params![p, sub.message],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_error)?;
        if let Some(old) = old {
            return if old == raw {
                Ok(())
            } else {
                Err("Message ID is already in use".into())
            };
        }
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM chat_outbox WHERE profile=?",
                [&p],
                |r| r.get(0),
            )
            .map_err(db_error)?;
        if count >= tsunagi::config::CHAT_OUTBOX_LIMIT as i64 {
            return Err("Chat queue is full".into());
        }
        tx.execute(
            "INSERT INTO chat_outbox(profile,message,body) VALUES(?,?,?)",
            params![p, sub.message, raw],
        )
        .map_err(db_error)?;
        tx.commit().map_err(db_error)
    })
    .await?;
    s.conversations.notify(0);
    s.conversations.wake.notify_one();
    Ok(())
}
pub(super) async fn list(
    s: &Service,
    p: EndpointId,
) -> Result<Vec<(Submission, Option<String>)>, String> {
    database(s, move |db| {
        let mut stmt = db
            .prepare("SELECT body,error FROM chat_outbox WHERE profile=? ORDER BY rowid")
            .map_err(db_error)?;
        let mut rows = stmt.query([p.to_string()]).map_err(db_error)?;
        let mut result = Vec::new();
        while let Some(row) = rows.next().map_err(db_error)? {
            let raw: String = row.get(0).map_err(db_error)?;
            result.push((
                serde_json::from_str(&raw).map_err(|_| "Invalid saved chat turn")?,
                row.get(1).map_err(db_error)?,
            ));
        }
        Ok(result)
    })
    .await
}
pub(super) async fn dismiss(s: &Service, p: EndpointId, message: String) -> Result<(), String> {
    database(s, move |db| {
        db.execute(
            "DELETE FROM chat_outbox WHERE profile=? AND message=? AND error IS NOT NULL",
            params![p.to_string(), message],
        )
        .map_err(db_error)?;
        Ok(())
    })
    .await?;
    s.conversations.notify(0);
    Ok(())
}
async fn finish(
    s: &Service,
    p: EndpointId,
    id: String,
    error: Option<String>,
) -> Result<(), String> {
    database(s, move |db| {
        if let Some(error) = error {
            db.execute(
                "UPDATE chat_outbox SET error=? WHERE profile=? AND message=?",
                params![error, p.to_string(), id],
            )
        } else {
            db.execute(
                "DELETE FROM chat_outbox WHERE profile=? AND message=?",
                params![p.to_string(), id],
            )
        }
        .map_err(db_error)?;
        Ok(())
    })
    .await?;
    s.conversations.notify(0);
    Ok(())
}
pub(super) fn start(service: &Arc<Service>) {
    let weak = Arc::downgrade(service);
    let wake = service.conversations.wake.clone();
    tokio::spawn(async move {
        let mut jobs = tokio::task::JoinSet::new();
        let mut running = BTreeSet::new();
        let mut delay = Duration::ZERO;
        loop {
            tokio::select! {
                _=wake.notified()=>{},
                _=tokio::time::sleep(delay)=>{},
                Some(result)=jobs.join_next(),if !jobs.is_empty()=>{if let Ok(key)=result{running.remove(&key);}}
            }
            let Some(s) = weak.upgrade() else { break };
            delay = Duration::from_secs(3);
            if !s.agent.plugins().airs {
                jobs.abort_all();
                running.clear();
                continue;
            }
            let Ok(p) = s.active_profile().await else {
                continue;
            };
            let Ok(rows) = list(&s, p).await else {
                continue;
            };
            if rows.is_empty() {
                delay = Duration::from_secs(30);
            }
            for (sub, error) in rows {
                let key = (p, sub.chat.clone());
                if error.is_some() || jobs.len() >= 4 || !running.insert(key.clone()) {
                    continue;
                }
                let s = s.clone();
                jobs.spawn(async move {
                    let result = turn::run(&s, p, &sub).await;
                    if !matches!(result, Ok(false)) {
                        let _ = finish(&s, p, sub.message, result.err()).await;
                    } else {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                    key
                });
            }
        }
    });
}
