use super::StateStore;
use crate::{
    Error, Result,
    identity::{ProfileAction, ProfileInfo, Profiles},
};
use iroh::{EndpointId, SecretKey};
use rusqlite::{Transaction, params};

// Keep the active network table as the ordinary storage API's working set.
// A switch exchanges two sets in one SQLite transaction, including paused
// networks and their local settings. Device-owned signed counters stay put.
const FIELDS: &str =
    "network_id,name,secret,created_at,auto_start,broadcast,exit_node,exit_via,protocols";
fn db(e: rusqlite::Error) -> Error {
    Error::Storage(format!("profile storage: {e}"))
}

impl StateStore {
    pub(crate) fn network_enabled_in_profiles(&self, network: crate::NetworkId) -> Result<bool> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM networks WHERE network_id=?1 AND auto_start=1
                UNION ALL SELECT 1 FROM parked_networks WHERE network_id=?1 AND auto_start=1)",
                [network.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .map_err(db)
    }
    pub(super) fn migrate_shared_profiles(&self) -> Result<()> {
        // A name belongs to its profile. Independently generated defaults can
        // have the same name; disambiguate them identically on every device.
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        let has_source:bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('identity_profiles') WHERE name='source')",[],|row|row.get(0)).map_err(db)?;
        if !has_source {
            tx.execute_batch("
            ALTER TABLE identity_profiles RENAME TO previous_profiles;
            CREATE TABLE identity_profiles(
                id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=32), name TEXT NOT NULL,
                secret_key BLOB NOT NULL CHECK(length(secret_key)=32),
                active INTEGER NOT NULL CHECK(active IN (0,1)), start_order TEXT NOT NULL DEFAULT '', source TEXT
            );
            INSERT INTO identity_profiles(id,name,secret_key,active,start_order)
                SELECT id,name,secret_key,active,start_order FROM previous_profiles;
            DROP TABLE previous_profiles;
            UPDATE identity_profiles SET source='' WHERE EXISTS(SELECT 1 FROM settings WHERE key='device_group_v1');
            UPDATE identity_profiles SET name=substr(name,1,length(name)-13)
                WHERE source='' AND substr(name,-13)=' · '||substr(lower(hex(id)),1,10)
                AND EXISTS(SELECT 1 FROM identity_profiles other WHERE other.name=substr(identity_profiles.name,1,length(identity_profiles.name)-13));
            CREATE UNIQUE INDEX one_active_profile ON identity_profiles(active) WHERE active=1;").map_err(db)?;
        }
        tx.execute_batch("CREATE TABLE IF NOT EXISTS deleted_profiles(id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=32), signature BLOB NOT NULL CHECK(length(signature)=64));
            PRAGMA user_version=13;").map_err(db)?;
        tx.commit().map_err(db)
    }
    pub(super) fn migrate_profiles(&self) -> Result<()> {
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS identity_profiles(
            id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=32), name TEXT NOT NULL UNIQUE,
            secret_key BLOB NOT NULL CHECK(length(secret_key)=32),
            active INTEGER NOT NULL CHECK(active IN (0,1)), start_order TEXT NOT NULL DEFAULT ''
        );
        CREATE UNIQUE INDEX IF NOT EXISTS one_active_profile ON identity_profiles(active) WHERE active=1;
        CREATE TABLE IF NOT EXISTS parked_networks(
            profile BLOB NOT NULL, network_id BLOB NOT NULL, name TEXT NOT NULL, secret BLOB NOT NULL,
            created_at INTEGER NOT NULL, auto_start INTEGER NOT NULL, broadcast INTEGER NOT NULL,
            exit_node INTEGER NOT NULL, exit_via BLOB, protocols TEXT,
            PRIMARY KEY(profile,network_id)
        );").map_err(db)?;
        if !tx
            .query_row("SELECT EXISTS(SELECT 1 FROM identity_profiles)", [], |r| {
                r.get::<_, bool>(0)
            })
            .map_err(db)?
        {
            Self::insert_profile(&tx, "Default", true)?;
        }
        tx.pragma_update(None, "user_version", 11).map_err(db)?;
        tx.commit().map_err(db)
    }

    pub(super) fn insert_profile(
        tx: &Transaction<'_>,
        name: &str,
        active: bool,
    ) -> Result<EndpointId> {
        let key = SecretKey::generate();
        let id = key.public();
        let secret = zeroize::Zeroizing::new(key.to_bytes());
        tx.execute(
            "INSERT INTO identity_profiles(id,name,secret_key,active) VALUES (?1,?2,?3,?4)",
            params![id.as_bytes().as_slice(), name, secret.as_slice(), active],
        )
        .map_err(db)?;
        Ok(id)
    }
    pub(super) fn stamp_local_profile_sources(&self) -> Result<()> {
        self.conn.execute("UPDATE identity_profiles SET source=(SELECT value FROM settings WHERE key='hostname') WHERE source IS NULL",[]).map_err(db)?;
        Ok(())
    }

    pub(crate) fn profiles(&self) -> Result<Profiles> {
        let mut stmt = self
            .conn
            .prepare("SELECT id,name,active,count(*) OVER (PARTITION BY name COLLATE NOCASE),COALESCE(source,''),count(*) OVER (PARTITION BY name COLLATE NOCASE,source COLLATE NOCASE) FROM identity_profiles ORDER BY name COLLATE NOCASE,id")
            .map_err(db)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, [u8; 32]>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, bool>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, u32>(5)?,
                ))
            })
            .map_err(db)?;
        let mut active = None;
        let mut entries = Vec::new();
        for row in rows {
            let (raw, mut name, selected, matches, source, hosts) = row.map_err(db)?;
            let id = EndpointId::from_bytes(&raw)
                .map_err(|_| self.corrupt("invalid profile public key"))?;
            if selected {
                active = Some(id);
            }
            if matches > 1 {
                if !source.is_empty() {
                    name.push_str(&format!(" · {source}"));
                }
                if source.is_empty() || hosts > 1 {
                    name.push_str(&format!(" · {}", &id.to_string()[..10]));
                }
            }
            entries.push(ProfileInfo { id, name });
        }
        Ok(Profiles {
            active: active.ok_or_else(|| self.corrupt("missing active profile"))?,
            entries,
        })
    }

    pub(crate) fn active_profile_key(&self) -> Result<SecretKey> {
        let (raw, secret) = self
            .conn
            .query_row(
                "SELECT id,secret_key FROM identity_profiles WHERE active=1",
                [],
                |r| {
                    Ok((
                        r.get::<_, [u8; 32]>(0)?,
                        zeroize::Zeroizing::new(r.get::<_, [u8; 32]>(1)?),
                    ))
                },
            )
            .map_err(db)?;
        let key = SecretKey::from_bytes(&secret);
        if key.public().as_bytes() != &raw {
            return Err(self.corrupt("profile key mismatch"));
        }
        Ok(key)
    }

    pub(crate) fn select_profile(&self, action: &ProfileAction) -> Result<Profiles> {
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        let current = self.profiles()?;
        let switch = current.needs_switch(action)?;
        if let ProfileAction::Rename(id, name) = action {
            let duplicate: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM identity_profiles WHERE id<>?1 AND name=?2 COLLATE NOCASE)",params![id.as_bytes().as_slice(),name.trim()],|r|r.get(0)).map_err(db)?;
            if duplicate {
                return Err(crate::Error::Rejected {
                    reason: "A profile with that name already exists".into(),
                });
            }
            tx.execute(
                "UPDATE identity_profiles SET name=?1 WHERE id=?2",
                params![name.trim(), id.as_bytes().as_slice()],
            )
            .map_err(db)?;
            let result = self.profiles()?;
            tx.commit().map_err(db)?;
            return Ok(result);
        }
        if let ProfileAction::Delete(id) = action {
            let raw = id.as_bytes().as_slice();
            let secret = zeroize::Zeroizing::new(
                tx.query_row(
                    "SELECT secret_key FROM identity_profiles WHERE id=?1",
                    [raw],
                    |r| r.get::<_, [u8; 32]>(0),
                )
                .map_err(db)?,
            );
            let deletion = super::group::Deletion::sign(&SecretKey::from_bytes(&secret));
            if deletion.id != *id {
                return Err(self.corrupt("profile key mismatch"));
            }
            if switch {
                let fallback = current
                    .entries
                    .iter()
                    .find(|p| p.id != *id)
                    .ok_or_else(|| self.corrupt("missing replacement profile"))?;
                self.switch_to(&tx, current.active, fallback.id)?;
            }
            self.erase_profile(&deletion)?;
            let result = self.profiles()?;
            tx.commit().map_err(db)?;
            return Ok(result);
        }
        if !switch {
            return Ok(current);
        }
        let target = match action {
            ProfileAction::Select(id) => *id,
            ProfileAction::Create(name) => {
                let id = Self::insert_profile(&tx, name.trim(), false)?;
                self.stamp_local_profile_sources()?;
                id
            }
            ProfileAction::List | ProfileAction::Delete(_) | ProfileAction::Rename(..) => {
                return Ok(current);
            }
        };
        self.switch_to(&tx, current.active, target)?;
        let result = self.profiles()?;
        tx.commit().map_err(db)?;
        Ok(result)
    }
    pub(super) fn switch_to(
        &self,
        tx: &Transaction<'_>,
        active: EndpointId,
        target: EndpointId,
    ) -> Result<()> {
        tx.execute(
            &format!(
                "INSERT INTO parked_networks(profile,{FIELDS}) SELECT ?1,{FIELDS} FROM networks"
            ),
            [active.as_bytes().as_slice()],
        )
        .map_err(db)?;
        tx.execute("DELETE FROM networks", []).map_err(db)?;
        tx.execute(&format!("INSERT INTO networks({FIELDS}) SELECT {FIELDS} FROM parked_networks WHERE profile=?1"), [target.as_bytes().as_slice()]).map_err(db)?;
        tx.execute(
            "DELETE FROM parked_networks WHERE profile=?1",
            [target.as_bytes().as_slice()],
        )
        .map_err(db)?;
        tx.execute("UPDATE identity_profiles SET active=0, start_order=COALESCE((SELECT value FROM settings WHERE key='network_start_order'),'') WHERE active=1", []).map_err(db)?;
        tx.execute(
            "UPDATE identity_profiles SET active=1 WHERE id=?1",
            [target.as_bytes().as_slice()],
        )
        .map_err(db)?;
        tx.execute("INSERT OR REPLACE INTO settings(key,value) SELECT 'network_start_order',start_order FROM identity_profiles WHERE active=1", []).map_err(db)?;
        self.active_profile_key()?;
        Ok(())
    }
}
