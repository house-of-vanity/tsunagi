//! Durable profile labels, authorized by the shared profile key like deletion.
//! The latest signed revision is also the Lamport counter. Both the label and
//! its counter commit together; concurrent edits use a deterministic tie break.
use super::StateStore;
use crate::{
    Result,
    identity::group_book::{bytes, reject},
};
use iroh::{EndpointId, SecretKey, Signature};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ProfileName {
    id: EndpointId,
    revision: u64,
    // A conflict tie breaker, not a separate grant of authority.
    author: EndpointId,
    #[serde(deserialize_with = "crate::identity::group_bounds::name")]
    name: String,
    signature: Signature,
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct ProfileNames(
    #[serde(deserialize_with = "crate::identity::group_bounds::list::<_,_,64>")] Vec<ProfileName>,
);

fn db(e: rusqlite::Error) -> crate::Error {
    crate::Error::Storage(format!("profile name storage: {e}"))
}
impl ProfileName {
    fn message(id: EndpointId, revision: u64, author: EndpointId, name: &str) -> Result<Vec<u8>> {
        if revision == 0
            || revision > i64::MAX as u64
            || name.is_empty()
            || name.trim() != name
            || name.len() > 96
            || name.chars().any(char::is_control)
        {
            return Err(reject("Invalid profile name or revision"));
        }
        bytes(&(b"tsunagi/profile-name/v1", id, revision, author, name))
    }
    fn verify(&self) -> Result<()> {
        self.id
            .verify(
                &Self::message(self.id, self.revision, self.author, &self.name)?,
                &self.signature,
            )
            .map_err(|_| reject("Invalid profile name signature"))
    }
    fn order(&self) -> (u64, EndpointId, &str) {
        (self.revision, self.author, &self.name)
    }
}
impl StateStore {
    fn profile_name_record(&self, id: EndpointId) -> Result<Option<ProfileName>> {
        let raw: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT record FROM profile_names WHERE profile=?1",
                [id.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(db)?;
        raw.map(|raw| {
            let record: ProfileName = postcard::from_bytes(&raw)
                .map_err(|_| self.corrupt("Invalid profile name record"))?;
            if record.id != id || record.verify().is_err() {
                return Err(self.corrupt("Invalid profile name signature"));
            }
            Ok(record)
        })
        .transpose()
    }
    // Caller holds the transaction for the label AND its signed revision.
    fn save_profile_name(&self, row: &ProfileName) -> Result<()> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO profile_names(profile,record) VALUES(?1,?2)",
                params![row.id.as_bytes().as_slice(), bytes(row)?],
            )
            .map_err(db)?;
        self.conn
            .execute(
                "UPDATE identity_profiles SET name=?1 WHERE id=?2",
                params![row.name, row.id.as_bytes().as_slice()],
            )
            .map_err(db)?;
        Ok(())
    }
    pub(super) fn rename_profile(&self, id: EndpointId, name: &str) -> Result<()> {
        let author = self
            .device_identity()?
            .ok_or_else(|| self.corrupt("Missing device identity"))?
            .endpoint_id();
        let revision = self.profile_name_record(id)?.map_or(0, |r| r.revision) + 1;
        let secret = zeroize::Zeroizing::new(
            self.conn
                .query_row(
                    "SELECT secret_key FROM identity_profiles WHERE id=?1",
                    [id.as_bytes().as_slice()],
                    |r| r.get::<_, [u8; 32]>(0),
                )
                .map_err(db)?,
        );
        let key = SecretKey::from_bytes(&secret);
        if key.public() != id {
            return Err(self.corrupt("Profile key mismatch"));
        }
        let signature = key.sign(&ProfileName::message(id, revision, author, name)?);
        self.save_profile_name(&ProfileName {
            id,
            revision,
            author,
            name: name.into(),
            signature,
        })
    }
    pub(crate) fn profile_names(&self) -> Result<ProfileNames> {
        let mut records = Vec::new();
        for profile in self.profiles()?.entries {
            if let Some(record) = self.profile_name_record(profile.id)? {
                records.push(record);
            }
        }
        Ok(ProfileNames(records))
    }
    pub(crate) fn merge_profile_names(&self, names: ProfileNames) -> Result<bool> {
        if names.0.len() > 64 {
            return Err(reject("Too many profile names"));
        }
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        let profiles = self.profiles()?;
        let mut changed = false;
        for row in names.0 {
            row.verify()?;
            // Unknown and deleted profiles cannot be recreated by name updates.
            if !profiles.entries.iter().any(|p| p.id == row.id) {
                continue;
            }
            if self
                .profile_name_record(row.id)?
                .is_none_or(|old| row.order() > old.order())
            {
                self.save_profile_name(&row)?;
                changed = true;
            }
        }
        tx.commit().map_err(db)?;
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::identity::ProfileAction;

    #[test]
    fn migration_preserves_legacy_names_and_failed_writes_do_not_advance_the_counter() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.sqlite");
        let store = StateStore::open(&path).unwrap();
        store.load_or_create_device_identity().unwrap();
        let id = store.profiles().unwrap().active;
        store
            .conn
            .execute_batch(
                "DROP TABLE profile_names; PRAGMA user_version=14;
            UPDATE identity_profiles SET name='Legacy name';",
            )
            .unwrap();
        drop(store);
        let store = StateStore::open(&path).unwrap();
        assert_eq!(store.profiles().unwrap().active, id);
        assert_eq!(store.profiles().unwrap().entries[0].name, "Legacy name");
        assert!(store.profile_names().unwrap().0.is_empty());
        store
            .select_profile(&ProfileAction::Rename(id, "Legacy name".into()))
            .unwrap();
        store
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER fail_name BEFORE UPDATE ON identity_profiles
            BEGIN SELECT RAISE(ABORT,'test write failure'); END;",
            )
            .unwrap();
        assert!(
            store
                .select_profile(&ProfileAction::Rename(id, "Failed".into()))
                .is_err()
        );
        assert_eq!(store.profile_names().unwrap().0[0].revision, 1);
        assert_eq!(store.profiles().unwrap().entries[0].name, "Legacy name");
        let record = store.profile_names().unwrap().0.remove(0);
        assert!(
            postcard::from_bytes::<ProfileNames>(
                &bytes(&ProfileNames(vec![record.clone(); 65])).unwrap()
            )
            .is_err()
        );
        let mut oversized = record;
        oversized.name = "x".repeat(97);
        assert!(
            postcard::from_bytes::<ProfileNames>(&bytes(&ProfileNames(vec![oversized])).unwrap())
                .is_err()
        );
    }

    #[test]
    fn names_converge_reject_forgery_and_survive_restart_without_replay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.sqlite");
        let store = StateStore::open(&path).unwrap();
        store.load_or_create_device_identity().unwrap();
        let id = store.profiles().unwrap().active;
        store
            .select_profile(&ProfileAction::Rename(id, "Work".into()))
            .unwrap();
        let first = store.profile_names().unwrap().0.remove(0);
        store
            .select_profile(&ProfileAction::Rename(id, "Research 日本語".into()))
            .unwrap();
        let latest = store.profile_names().unwrap().0.remove(0);
        assert!(
            !store
                .merge_profile_names(ProfileNames(vec![first.clone()]))
                .unwrap()
        );
        let mut forged = latest.clone();
        forged.name = "Forged".into();
        forged.revision += 1;
        assert!(
            store
                .merge_profile_names(ProfileNames(vec![forged]))
                .is_err()
        );
        // Build a real concurrent edit using the shared profile key.
        let secret: [u8; 32] = store
            .conn
            .query_row(
                "SELECT secret_key FROM identity_profiles WHERE id=?1",
                [id.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        let key = SecretKey::from_bytes(&secret);
        let mut concurrent = latest.clone();
        concurrent.author = SecretKey::generate().public();
        concurrent.name = "Concurrent".into();
        concurrent.signature = key.sign(
            &ProfileName::message(id, concurrent.revision, concurrent.author, &concurrent.name)
                .unwrap(),
        );
        let winner = if latest.order() > concurrent.order() {
            latest.clone()
        } else {
            concurrent.clone()
        };
        for records in [
            vec![latest.clone(), concurrent.clone()],
            vec![concurrent, latest, first],
        ] {
            store.merge_profile_names(ProfileNames(records)).unwrap();
            assert_eq!(store.profiles().unwrap().entries[0].name, winner.name);
        }
        drop(store);
        let store = StateStore::open(&path).unwrap();
        assert_eq!(store.profiles().unwrap().entries[0].name, winner.name);
        // Saving the same text creates a revision too: repairs pre-upgrade local labels.
        store
            .select_profile(&ProfileAction::Rename(id, winner.name.clone()))
            .unwrap();
        assert_eq!(
            store.profile_names().unwrap().0[0].revision,
            winner.revision + 1
        );
        store
            .select_profile(&ProfileAction::Create("Other".into()))
            .unwrap();
        store.select_profile(&ProfileAction::Delete(id)).unwrap();
        assert!(
            !store
                .merge_profile_names(ProfileNames(vec![winner]))
                .unwrap()
        );
        assert!(store.profile_names().unwrap().0.is_empty());
    }
}
