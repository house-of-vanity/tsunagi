use super::StateStore;
use crate::{
    DeviceIdentity, Result,
    ai::{ObjectId, ProfileObject},
    config::{AI_OBJECT_BYTES, AI_OBJECT_COUNT},
    identity::group_book::{bytes, reject},
};
use iroh::EndpointId;
use rusqlite::{OptionalExtension, params};

fn db(e: rusqlite::Error) -> crate::Error {
    crate::Error::Storage(format!("AI object storage: {e}"))
}
fn signed(p: EndpointId, id: ObjectId, v: u64, content: &Option<String>) -> Result<Vec<u8>> {
    if v == 0 || v > i64::MAX as u64 || content.as_ref().is_some_and(|s| s.len() > AI_OBJECT_BYTES)
    {
        return Err(reject("Invalid AI object size or revision"));
    }
    bytes(&(b"tsunagi/profile-object/v1", p, id, v, content))
}
impl StateStore {
    pub(crate) fn require_ai_profile(&self, p: EndpointId) -> Result<()> {
        if self.profiles()?.active != p {
            return Err(reject("AI profile is inactive"));
        }
        Ok(())
    }
    pub(crate) fn ai_index(&self, p: EndpointId) -> Result<Vec<(ObjectId, u64)>> {
        self.require_ai_profile(p)?;
        let mut stmt = self
            .conn
            .prepare("SELECT object,version FROM ai_objects WHERE profile=? ORDER BY object")
            .map_err(db)?;
        stmt.query_map([p.as_bytes().as_slice()], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(db)?
        .map(|row| {
            let (id, version) = row.map_err(db)?;
            Ok((
                postcard::from_bytes(&id).map_err(|_| self.corrupt("Invalid AI object id"))?,
                version
                    .try_into()
                    .map_err(|_| self.corrupt("Invalid AI revision"))?,
            ))
        })
        .collect()
    }
    pub(crate) fn ai_object(&self, p: EndpointId, id: ObjectId) -> Result<Option<ProfileObject>> {
        self.require_ai_profile(p)?;
        let raw: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT record FROM ai_objects WHERE profile=? AND object=?",
                params![p.as_bytes().as_slice(), bytes(&id)?],
                |r| r.get(0),
            )
            .optional()
            .map_err(db)?;
        raw.map(|raw| {
            let row: ProfileObject =
                postcard::from_bytes(&raw).map_err(|_| self.corrupt("Invalid AI object"))?;
            if row.profile != p
                || row.id != id
                || id
                    .home
                    .verify(&signed(p, id, row.version, &row.content)?, &row.signature)
                    .is_err()
            {
                return Err(self.corrupt("Invalid AI object signature"));
            }
            Ok(row)
        })
        .transpose()
    }
    fn save_ai_revision(&self, row: &ProfileObject) -> Result<()> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM ai_objects WHERE profile=?",
                [row.profile.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .map_err(db)?;
        if count >= AI_OBJECT_COUNT as i64 && self.ai_object(row.profile, row.id)?.is_none() {
            return Err(reject("AI profile object limit reached"));
        }
        self.conn
            .execute(
                "INSERT OR REPLACE INTO ai_objects(profile,object,version,record) VALUES(?,?,?,?)",
                params![
                    row.profile.as_bytes().as_slice(),
                    bytes(&row.id)?,
                    row.version as i64,
                    bytes(row)?
                ],
            )
            .map_err(db)?;
        Ok(())
    }
    pub(crate) fn edit_ai_object(
        &self,
        key: &DeviceIdentity,
        p: EndpointId,
        id: ObjectId,
        expected: u64,
        content: Option<String>,
    ) -> Result<ProfileObject> {
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        let old = self.ai_object(p, id)?;
        if id.home != key.endpoint_id()
            || old.as_ref().map_or(0, |r| r.version) != expected
            || old.as_ref().is_some_and(|r| r.content.is_none())
            || (old.is_none() && content.is_none())
        {
            return Err(reject("AI object changed or was deleted"));
        }
        let version = expected
            .checked_add(1)
            .ok_or_else(|| reject("AI revision exhausted"))?;
        let signature = key.sign(&signed(p, id, version, &content)?);
        let row = ProfileObject {
            profile: p,
            id,
            version,
            content,
            signature,
        };
        self.save_ai_revision(&row)?;
        tx.commit().map_err(db)?;
        Ok(row)
    }
    pub(crate) fn merge_ai_object(&self, p: EndpointId, row: &ProfileObject) -> Result<()> {
        if row.profile != p
            || row
                .id
                .home
                .verify(
                    &signed(p, row.id, row.version, &row.content)?,
                    &row.signature,
                )
                .is_err()
        {
            return Err(reject("Invalid AI object proof"));
        }
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        if let Some(old) = self.ai_object(p, row.id)? {
            if old.version == row.version && old.content != row.content {
                return Err(reject("Conflicting signed AI revision"));
            }
            if old.version >= row.version || old.content.is_none() {
                return Ok(());
            }
        }
        self.save_ai_revision(row)?;
        tx.commit().map_err(db)
    }
}
