//! Portable profile material. Device transport keys, host routes, exit choices,
//! provider credentials and local activation preferences have no wire fields.
use super::{StateStore, now_unix};
use crate::{
    DeviceIdentity, Error, NetworkId, NetworkName, NetworkSecret, Result,
    identity::{
        NetworkKeys,
        group_book::{bytes, reject},
    },
};
use iroh::{EndpointId, SecretKey, Signature};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

#[derive(Serialize, Deserialize)]
pub(crate) struct Key {
    id: EndpointId,
    #[serde(deserialize_with = "crate::identity::group_bounds::name")]
    name: String,
    #[serde(deserialize_with = "crate::identity::group_bounds::name")]
    source: String,
    secret: [u8; 32],
}
impl Drop for Key {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Assignment {
    profile: EndpointId,
    net: NetworkId,
    revision: u64,
    author: EndpointId,
    #[serde(deserialize_with = "crate::identity::group_bounds::name")]
    name: String,
    #[serde(deserialize_with = "crate::identity::group_bounds::secret")]
    secret: Vec<u8>,
}
impl Drop for Assignment {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Signed {
    value: Assignment,
    sig: Signature,
}
const DELETION_LIMIT: usize = 1024;
#[derive(Serialize, Deserialize)]
pub(super) struct Deletion {
    pub(super) id: EndpointId,
    signature: Signature,
}
impl Deletion {
    fn message(id: EndpointId) -> Vec<u8> {
        [b"tsunagi/profile/delete/v1\0".as_slice(), id.as_bytes()].concat()
    }
    pub(super) fn sign(key: &SecretKey) -> Self {
        let id = key.public();
        Self {
            id,
            signature: key.sign(&Self::message(id)),
        }
    }
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Vault {
    #[serde(deserialize_with = "crate::identity::group_bounds::list::<_,_,64>")]
    keys: Vec<Key>,
    #[serde(
        deserialize_with = "crate::identity::group_bounds::list::<_,_,{crate::config::GROUP_NETWORK_LIMIT}>"
    )]
    records: Vec<Signed>,
    #[serde(deserialize_with = "crate::identity::group_bounds::list::<_,_,DELETION_LIMIT>")]
    deleted: Vec<Deletion>,
}
type Records = BTreeMap<(EndpointId, NetworkId), Signed>;
impl Vault {
    pub(crate) fn omit_networks(&mut self) {
        self.records.clear();
    }
}
fn db(e: rusqlite::Error) -> Error {
    Error::Storage(format!("device group storage: {e}"))
}
fn decode<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T> {
    postcard::from_bytes(b).map_err(|_| reject("Invalid saved device group record"))
}
type Configs = BTreeMap<(EndpointId, NetworkId), (String, NetworkSecret)>;

impl StateStore {
    fn deletions(&self) -> Result<Vec<Deletion>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id,signature FROM deleted_profiles ORDER BY id")
            .map_err(db)?;
        stmt.query_map([], |r| {
            Ok((r.get::<_, [u8; 32]>(0)?, r.get::<_, [u8; 64]>(1)?))
        })
        .map_err(db)?
        .map(|r| {
            let (raw, sig) = r.map_err(db)?;
            let id = EndpointId::from_bytes(&raw)
                .map_err(|_| self.corrupt("invalid deleted profile ID"))?;
            Ok(Deletion {
                id,
                signature: Signature::from_bytes(&sig),
            })
        })
        .collect()
    }
    // Called in the same transaction as switching an affected active profile.
    pub(super) fn erase_profile(&self, deletion: &Deletion) -> Result<()> {
        let id = deletion.id.as_bytes().as_slice();
        self.conn
            .execute("DELETE FROM profile_names WHERE profile=?1", [id])
            .map_err(db)?;
        self.conn
            .execute("DELETE FROM ai_objects WHERE profile=?1", [id])
            .map_err(db)?;
        let count: u32 = self
            .conn
            .query_row("SELECT COUNT(*) FROM deleted_profiles", [], |r| r.get(0))
            .map_err(db)?;
        if count as usize >= DELETION_LIMIT {
            return Err(reject("Deleted profile history limit reached"));
        }
        self.conn
            .execute(
                "INSERT INTO deleted_profiles VALUES(?1,?2)",
                params![id, deletion.signature.to_bytes().as_slice()],
            )
            .map_err(db)?;
        self.conn
            .execute("DELETE FROM parked_networks WHERE profile=?1", [id])
            .map_err(db)?;
        self.conn
            .execute("DELETE FROM profile_network_records WHERE profile=?1", [id])
            .map_err(db)?;
        self.conn
            .execute("DELETE FROM identity_profiles WHERE id=?1", [id])
            .map_err(db)?;
        Ok(())
    }
    pub(crate) fn group_data_version(&self) -> Result<i64> {
        self.conn
            .query_row("SELECT total_changes()", [], |r| r.get(0))
            .map_err(db)
    }
    pub(super) fn migrate_group(&self) -> Result<()> {
        self.conn.execute_batch("BEGIN; CREATE TABLE IF NOT EXISTS profile_network_records(
            profile BLOB NOT NULL, network BLOB NOT NULL, record BLOB NOT NULL, PRIMARY KEY(profile,network));
            PRAGMA user_version=12; COMMIT;").map_err(db)
    }
    fn profile_keys(&self) -> Result<Vec<Key>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id,name,secret_key,COALESCE(source,'') FROM identity_profiles ORDER BY id",
            )
            .map_err(db)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, [u8; 32]>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, [u8; 32]>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(db)?;
        rows.map(|r| {
            let (id, name, secret, source) = r.map_err(db)?;
            Ok(Key {
                id: EndpointId::from_bytes(&id)
                    .map_err(|_| reject("Invalid stored profile key"))?,
                name,
                source,
                secret,
            })
        })
        .collect()
    }
    fn configs(&self) -> Result<Configs> {
        let mut stmt=self.conn.prepare("SELECT p.id,n.network_id,n.name,n.secret FROM networks n,identity_profiles p WHERE p.active=1 UNION ALL SELECT profile,network_id,name,secret FROM parked_networks").map_err(db)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, [u8; 32]>(0)?,
                    r.get::<_, [u8; 32]>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })
            .map_err(db)?;
        rows.map(|r| {
            let (p, n, name, s) = r.map_err(db)?;
            Ok((
                (
                    EndpointId::from_bytes(&p).map_err(|_| reject("Invalid profile"))?,
                    NetworkId::from_bytes(n),
                ),
                (name, NetworkSecret::from_bytes(s)?),
            ))
        })
        .collect()
    }
    pub(crate) fn group_networks(&self) -> Result<Vec<(NetworkId, String)>> {
        let mut stmt=self.conn.prepare("SELECT network_id,name FROM networks UNION SELECT network_id,name FROM parked_networks ORDER BY name,network_id").map_err(db)?;
        stmt.query_map([], |r| Ok((NetworkId::from_bytes(r.get(0)?), r.get(1)?)))
            .map_err(db)?
            .collect::<rusqlite::Result<_>>()
            .map_err(db)
    }
    fn network_records(&self) -> Result<Records> {
        let mut stmt = self
            .conn
            .prepare("SELECT record FROM profile_network_records")
            .map_err(db)?;
        stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))
            .map_err(db)?
            .map(|r| {
                let record: Signed = decode(&zeroize::Zeroizing::new(r.map_err(db)?))?;
                Ok(((record.value.profile, record.value.net), record))
            })
            .collect()
    }
    fn save_assignment(&self, record: &Signed) -> Result<()> {
        let data = zeroize::Zeroizing::new(bytes(record)?);
        self.conn
            .execute(
                "INSERT OR REPLACE INTO profile_network_records VALUES(?1,?2,?3)",
                params![
                    record.value.profile.as_bytes().as_slice(),
                    record.value.net.as_bytes().as_slice(),
                    data.as_slice()
                ],
            )
            .map_err(db)?;
        Ok(())
    }
    // Called inside a transaction both before export and before merging a
    // replica, so a not-yet-exported local edit participates in conflict resolution.
    fn capture(&self, device: EndpointId) -> Result<Vault> {
        let keys = self.profile_keys()?;
        let configs = self.configs()?;
        let mut records = self.network_records()?;
        let indexes: BTreeSet<_> = configs.keys().chain(records.keys()).copied().collect();
        if indexes.len() > crate::config::GROUP_NETWORK_LIMIT {
            return Err(reject("Too many profile network records to synchronize"));
        }
        for index @ (profile, net) in indexes {
            let configured = configs.get(&index);
            let old = records.get(&index);
            if old.is_some_and(|r| (!r.value.secret.is_empty()) == configured.is_some()) {
                continue;
            }
            let signing = keys
                .iter()
                .find(|k| k.id == profile)
                .ok_or_else(|| reject("Unknown profile for stored network"))?;
            let revision = old
                .map_or(0, |r| r.value.revision)
                .checked_add(1)
                .ok_or_else(|| reject("Network record version exhausted"))?;
            let (name, secret) = configured
                .map(|(n, s)| (n.clone(), s.expose().to_vec()))
                .unwrap_or_default();
            let value = Assignment {
                profile,
                net,
                author: device,
                revision,
                name,
                secret,
            };
            let msg = zeroize::Zeroizing::new(bytes(&(b"tsunagi/group/network/v1", &value))?);
            let signed = Signed {
                sig: SecretKey::from_bytes(&signing.secret).sign(&msg),
                value,
            };
            self.save_assignment(&signed)?;
            records.insert(index, signed);
        }
        Ok(Vault {
            keys,
            records: records.into_values().collect(),
            deleted: self.deletions()?,
        })
    }
    pub(crate) fn export_vault(&self, device: EndpointId) -> Result<Vault> {
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        let snapshot = self.capture(device)?;
        tx.commit().map_err(db)?;
        Ok(snapshot)
    }
    pub(crate) fn import_vault(
        &self,
        device: EndpointId,
        bundle: Vault,
        retired: BTreeMap<NetworkId, NetworkId>,
    ) -> Result<bool> {
        if bundle.keys.len() > 64 || bundle.records.len() > crate::config::GROUP_NETWORK_LIMIT {
            return Err(reject("Group catalogue exceeds local limits"));
        }
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        let local = self.capture(device)?;
        let (mut dirty, deleted) =
            self.merge_profiles(&tx, bundle.keys, bundle.deleted, &local.deleted)?;
        let profiles = self.profiles()?;
        let mut versions: BTreeMap<_, _> = local
            .records
            .into_iter()
            .map(|r| {
                (
                    (r.value.profile, r.value.net),
                    (r.value.revision, r.value.author),
                )
            })
            .collect();
        let mut incoming = bundle.records;
        incoming.retain(|r| !deleted.contains(&r.value.profile));
        self.merge_network_records(
            &tx,
            &profiles,
            &mut versions,
            incoming,
            &retired,
            &mut dirty,
        )?;
        tx.commit().map_err(db)?;
        Ok(dirty)
    }

    fn merge_profiles(
        &self,
        tx: &Transaction<'_>,
        keys: Vec<Key>,
        deletions: Vec<Deletion>,
        known: &[Deletion],
    ) -> Result<(bool, BTreeSet<EndpointId>)> {
        let profiles = self.profiles()?;
        let mut deleted: BTreeSet<_> = known.iter().map(|d| d.id).collect();
        let mut fresh = Vec::new();
        for d in deletions {
            if deleted.insert(d.id) {
                d.id.verify(&Deletion::message(d.id), &d.signature)
                    .map_err(|_| reject("Invalid signed profile deletion"))?;
                fresh.push(d);
            }
        }
        if deleted.len() > DELETION_LIMIT {
            return Err(reject("Deleted profile history limit reached"));
        }
        let mut live: BTreeSet<_> = profiles
            .entries
            .iter()
            .map(|p| p.id)
            .filter(|id| !deleted.contains(id))
            .collect();
        for k in keys {
            if SecretKey::from_bytes(&k.secret).public() != k.id
                || k.name.is_empty()
                || k.name.len() > 96
                || k.name.chars().any(char::is_control)
            {
                return Err(reject("Invalid profile in device group"));
            }
            if deleted.contains(&k.id) || !live.insert(k.id) {
                continue;
            }
            if live.len() > 64 {
                return Err(reject("Profile limit reached"));
            }
            tx.execute(
                "INSERT INTO identity_profiles(id,name,secret_key,active,source) VALUES(?1,?2,?3,0,?4)",
                params![k.id.as_bytes().as_slice(), &k.name, k.secret.as_slice(),&k.source],
            )
            .map_err(db)?;
        }
        let switching = deleted.contains(&profiles.active);
        if switching {
            // Concurrent deletions can exhaust every previous choice. Keep the
            // agent usable with a fresh identity, never revive a deleted key.
            let next = match self
                .profiles()?
                .entries
                .into_iter()
                .find(|p| live.contains(&p.id))
            {
                Some(p) => p.id,
                None => {
                    let id = Self::insert_profile(tx, "Default", false)?;
                    self.stamp_local_profile_sources()?;
                    id
                }
            };
            self.switch_to(tx, profiles.active, next)?;
        }
        for d in fresh {
            self.erase_profile(&d)?;
        }
        Ok((switching, deleted))
    }
    fn merge_network_records(
        &self,
        tx: &Transaction<'_>,
        profiles: &crate::identity::Profiles,
        versions: &mut BTreeMap<(EndpointId, NetworkId), (u64, EndpointId)>,
        mut incoming: Vec<Signed>,
        retired: &BTreeMap<NetworkId, NetworkId>,
        dirty: &mut bool,
    ) -> Result<()> {
        // Install replacement credentials before tombstones so a returning
        // device carries its own local start and broadcast policy across.
        incoming.sort_by_key(|r| r.value.secret.is_empty());
        for record in incoming {
            let a = &record.value;
            let idx = (a.profile, a.net);
            let stamp = (a.revision, a.author);
            if versions.get(&idx).is_some_and(|s| *s >= stamp) {
                continue;
            }
            if !profiles.entries.iter().any(|p| p.id == a.profile)
                || a.revision == 0
                || a.revision == u64::MAX
                || a.profile
                    .verify(
                        &zeroize::Zeroizing::new(bytes(&(b"tsunagi/group/network/v1", a))?),
                        &record.sig,
                    )
                    .is_err()
            {
                return Err(reject("Invalid signed profile network record"));
            }
            if !a.secret.is_empty() {
                if retired.contains_key(&a.net) {
                    continue;
                }
                let n = NetworkName::new(&a.name)?;
                let s = NetworkSecret::from_bytes(a.secret.clone())?;
                if NetworkKeys::derive(&n, &s).network_id() != a.net {
                    return Err(reject("Invalid derived network ID"));
                }
                for (old, new) in retired {
                    if *new == a.net {
                        *dirty |= self.rekey(*old, *new, &s)?;
                    }
                }
            }
            let p = a.profile.as_bytes().as_slice();
            let n = a.net.as_bytes().as_slice();
            if a.profile == profiles.active {
                let changed=if a.secret.is_empty(){tx.execute("DELETE FROM networks WHERE network_id=?1",[n])}else{
                    tx.execute("INSERT OR IGNORE INTO networks(network_id,name,secret,created_at,auto_start,broadcast) VALUES(?1,?2,?3,?4,1,0)",params![n,&a.name,&a.secret,now_unix()])
                }.map_err(db)?;
                *dirty |= changed > 0;
            } else if a.secret.is_empty() {
                tx.execute(
                    "DELETE FROM parked_networks WHERE profile=?1 AND network_id=?2",
                    params![p, n],
                )
                .map_err(db)?;
            } else {
                tx.execute("INSERT OR IGNORE INTO parked_networks(profile,network_id,name,secret,created_at,auto_start,broadcast,exit_node) VALUES(?1,?2,?3,?4,?5,1,0,0)",params![p,n,&a.name,&a.secret,now_unix()]).map_err(db)?;
            }
            self.save_assignment(&record)?;
            versions.insert(idx, stamp);
        }
        for id in retired.keys() {
            let n = id.as_bytes().as_slice();
            *dirty |= tx
                .execute("DELETE FROM networks WHERE network_id=?1", [n])
                .map_err(db)?
                > 0;
            tx.execute("DELETE FROM parked_networks WHERE network_id=?1", [n])
                .map_err(db)?;
        }
        Ok(())
    }
    pub(crate) fn remove_group_member(
        &self,
        local: &mut crate::agent::group::Local,
        device: &DeviceIdentity,
        peer: EndpointId,
        ids: &[NetworkId],
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        let mut replacements = Vec::new();
        for id in ids {
            let n = id.as_bytes().as_slice();
            let name:String=tx.query_row("SELECT name FROM networks WHERE network_id=?1 UNION SELECT name FROM parked_networks WHERE network_id=?1",[n],|r|r.get(0)).optional().map_err(db)?.ok_or_else(||reject("Network selection changed"))?;
            let secret = NetworkSecret::generate();
            let new = NetworkKeys::derive(&NetworkName::new(name)?, &secret).network_id();
            self.rekey(*id, new, &secret)?;
            replacements.push((*id, new));
        }
        local.book.remove(device, peer, replacements)?;
        local.save(self)?;
        if !ids.is_empty() {
            self.capture(device.endpoint_id())?;
        }
        tx.commit().map_err(db)
    }
    fn rekey(&self, old: NetworkId, new: NetworkId, secret: &NetworkSecret) -> Result<bool> {
        let mut active = false;
        for table in ["networks", "parked_networks"] {
            let count=self.conn.execute(&format!("UPDATE OR IGNORE {table} SET network_id=?2,secret=?3,exit_via=NULL WHERE network_id=?1"),params![old.as_bytes().as_slice(),new.as_bytes().as_slice(),secret.expose()]).map_err(db)?;
            active |= table == "networks" && count > 0;
        }
        let old = old.to_string();
        let new = new.to_string();
        self.conn.execute("UPDATE settings SET value=replace(value,?1,?2) WHERE key='network_start_order' AND instr(value,?1)>0",params![old,new]).map_err(db)?;
        self.conn.execute("UPDATE identity_profiles SET start_order=replace(start_order,?1,?2) WHERE instr(start_order,?1)>0",params![old,new]).map_err(db)?;
        Ok(active)
    }
}
