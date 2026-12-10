use super::provider;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, RwLock},
};
use tsunagi::{
    NetworkId,
    ai::{EndpointBadge, PublishedEndpoint},
    config::AI_ENDPOINT_LIMIT,
    iroh_types::EndpointId,
};

/// Owner-private endpoint configuration. Never include it in a report or diagnostic.
#[derive(Clone, Serialize, Deserialize)]
pub struct Endpoint {
    #[serde(default)]
    pub(crate) profile: Option<EndpointId>,
    #[serde(default)]
    pub(crate) cli: crate::codex_cli::CliKind,
    #[serde(default)]
    pub(crate) selection: String,
    pub(crate) meta: PublishedEndpoint,
    pub(crate) address: String,
    pub(crate) key: Option<String>,
    pub(crate) networks: BTreeSet<String>,
}
type Entries = BTreeMap<String, Endpoint>;

/// Local configuration and the provider implementation shared by all networks of one agent.
pub struct Registry {
    pub(crate) path: PathBuf,
    entries: RwLock<Entries>,
    writer: std::sync::Mutex<()>,
    pub(crate) http: reqwest::Client,
}
impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AI provider registry")
    }
}
fn db_err(_: rusqlite::Error) -> String {
    "Cannot read or write local AI provider database".into()
}
impl Registry {
    pub(crate) async fn open(
        path: PathBuf,
        legacy_owner: Option<EndpointId>,
    ) -> Result<Arc<Self>, String> {
        tokio::task::spawn_blocking(move || {
            let db = Connection::open(&path).map_err(db_err)?;
            tsunagi::storage::restrict_path_permissions(&path).map_err(|e| e.to_string())?;
            db.execute_batch("CREATE TABLE IF NOT EXISTS chat_outbox(profile TEXT NOT NULL, message TEXT NOT NULL, body TEXT NOT NULL, error TEXT, PRIMARY KEY(profile,message))").map_err(db_err)?;
            db.execute_batch("CREATE TABLE IF NOT EXISTS providers(id INTEGER PRIMARY KEY CHECK(id=1), entries TEXT NOT NULL)").map_err(db_err)?;
            let raw: Option<String> = db
                .query_row("SELECT entries FROM providers WHERE id=1", [], |row| row.get(0))
                .optional()
                .map_err(db_err)?;
            let mut entries:Entries = match raw {
                Some(raw) => serde_json::from_str(&raw).map_err(|_| "Invalid saved provider configuration")?,
                None => BTreeMap::new(),
            };
            // Attribute old installations only when there is a single possible owner.
            if let Some(owner)=legacy_owner && entries.values().any(|e|e.profile.is_none()) {
                for e in entries.values_mut(){e.profile.get_or_insert(owner);}
                let data=zeroize::Zeroizing::new(serde_json::to_string(&entries).map_err(|_|"Invalid provider database")?);
                db.execute("UPDATE providers SET entries=?1 WHERE id=1",[data.as_str()]).map_err(db_err)?;
            }
            let http = crate::http_client()?
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(std::time::Duration::from_secs(10))
                .build()
                .map_err(|_| "Cannot create provider HTTP client")?;
            Ok(Arc::new(Self { path, entries: RwLock::new(entries), writer: Default::default(), http }))
        })
        .await
        .map_err(|_| "Provider database worker stopped")?
    }
    pub(crate) fn list(&self, profile: EndpointId) -> Vec<Endpoint> {
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|e| e.profile == Some(profile))
            .cloned()
            .collect()
    }
    pub(crate) fn lookup(&self, profile: EndpointId, id: &[u8; 16]) -> Result<Endpoint, String> {
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&hex::encode(id))
            .filter(|e| e.profile == Some(profile))
            .cloned()
            .ok_or_else(|| "Unknown endpoint".into())
    }
    async fn edit(
        self: &Arc<Self>,
        change: impl FnOnce(&mut Entries) -> Result<(), String> + Send + 'static,
    ) -> Result<(), String> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = this.writer.lock().map_err(|_| "Provider configuration lock unavailable")?;
            let mut rows = this.entries.read().unwrap_or_else(|e| e.into_inner()).clone();
            change(&mut rows)?;
            let data = zeroize::Zeroizing::new(serde_json::to_string(&rows).map_err(|_| "Cannot encode provider configuration")?);
            let db = Connection::open(&this.path).map_err(db_err)?;
            db.execute(
                "INSERT INTO providers VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET entries=excluded.entries",
                [data.as_str()],
            ).map_err(db_err)?;
            *this.entries.write().unwrap_or_else(|e| e.into_inner()) = rows;
            Ok(())
        })
        .await
        .map_err(|_| "Provider database worker stopped")?
    }
    pub(crate) async fn save(
        self: &Arc<Self>,
        profile: EndpointId,
        id: Option<String>,
        name: String,
        cli: Option<(crate::codex_cli::CliKind, String)>,
        address: String,
        key: Option<String>,
    ) -> Result<[u8; 16], String> {
        let create = id.is_none();
        let raw_id = match id {
            Some(id) => parse_id(&id)?,
            None => rand::random(),
        };
        let meta = PublishedEndpoint {
            id: raw_id,
            name,
            badge: if cli.is_some() {
                EndpointBadge::Local
            } else {
                EndpointBadge::Remote
            },
        };
        if !meta.valid()
            || address.is_empty()
            || address.len() > 2048
            || address.chars().any(char::is_control)
            || key
                .as_ref()
                .is_some_and(|x| x.len() > 8192 || x.chars().any(char::is_control))
        {
            return Err("Invalid endpoint name, address or credential".into());
        }
        if cli.is_none() {
            provider::api_root(&address)?;
        }
        self.edit(move |rows| {
            let id = hex::encode(raw_id);
            if create && rows.len() >= AI_ENDPOINT_LIMIT {
                return Err("Endpoint limit reached".into());
            }
            if !create && rows.get(&id).is_none_or(|e| e.profile != Some(profile)) {
                return Err("Endpoint was deleted".into());
            }
            let old = rows.remove(&id);
            let key = key
                .or_else(|| {
                    old.as_ref().and_then(|e| {
                        (e.address == address && e.meta.badge == meta.badge)
                            .then(|| e.key.clone())
                            .flatten()
                    })
                })
                .filter(|k| !k.is_empty());
            let networks = old.map(|e| e.networks).unwrap_or_default();
            rows.insert(
                id,
                Endpoint {
                    profile: Some(profile),
                    cli: cli.as_ref().map(|(kind, _)| *kind).unwrap_or_default(),
                    selection: cli.map(|(_, selection)| selection).unwrap_or_default(),
                    meta,
                    address,
                    key,
                    networks,
                },
            );
            Ok(())
        })
        .await?;
        Ok(raw_id)
    }
    pub(crate) async fn publish(
        self: &Arc<Self>,
        profile: EndpointId,
        network: NetworkId,
        id: String,
        enabled: bool,
    ) -> Result<(), String> {
        self.edit(move |rows| {
            let row = rows
                .get_mut(&id)
                .filter(|e| e.profile == Some(profile))
                .ok_or("Unknown endpoint")?;
            if enabled {
                row.networks.insert(network.to_string());
            } else {
                row.networks.remove(&network.to_string());
            }
            Ok(())
        })
        .await
    }
    pub(crate) async fn remove(
        self: &Arc<Self>,
        profile: EndpointId,
        id: String,
    ) -> Result<(), String> {
        self.edit(move |rows| {
            if rows.get(&id).is_none_or(|e| e.profile != Some(profile)) {
                return Err("Unknown endpoint".into());
            }
            rows.remove(&id)
                .map(|_| ())
                .ok_or_else(|| "Unknown endpoint".into())
        })
        .await
    }
    pub(crate) async fn forget(
        self: &Arc<Self>,
        profile: EndpointId,
        network: NetworkId,
    ) -> Result<(), String> {
        self.edit(move |rows| {
            for e in rows.values_mut().filter(|e| e.profile == Some(profile)) {
                e.networks.remove(&network.to_string());
            }
            Ok(())
        })
        .await
    }
}

pub(crate) fn parse_id(id: &str) -> Result<[u8; 16], String> {
    let mut out = [0; 16];
    hex::decode_to_slice(id, &mut out).map_err(|_| "Invalid endpoint id")?;
    Ok(out)
}
