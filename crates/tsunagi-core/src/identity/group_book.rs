//! Device-signed admissions and removals. Each admission is a new seat;
//! disconnects and repeated delivery cannot admit a previously removed seat.
use crate::{DeviceIdentity, Error, Result};
use iroh::{EndpointId, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) type Nonce = [u8; 16];
pub(crate) type Hash = [u8; 32];
pub(crate) fn reject(reason: &str) -> Error {
    Error::Rejected {
        reason: reason.into(),
    }
}
pub(crate) fn bytes<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    postcard::to_stdvec(v).map_err(|_| reject("Cannot encode device group"))
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Origin {
    pub founder: EndpointId,
    pub nonce: Nonce,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Edit {
    Add(Signature),
    Remove(
        #[serde(
            deserialize_with = "crate::identity::group_bounds::list::<_,_,{crate::config::GROUP_NETWORK_LIMIT}>"
        )]
        Vec<(crate::NetworkId, crate::NetworkId)>,
    ),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Operation {
    author: EndpointId,
    author_seat: Nonce,
    peer: EndpointId,
    seat: Nonce,
    #[serde(
        deserialize_with = "crate::identity::group_bounds::list::<_,_,{crate::config::GROUP_HISTORY_LIMIT}>"
    )]
    parents: Vec<Hash>,
    edit: Edit,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Record {
    op: Operation,
    sig: Signature,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Book {
    pub origin: Origin,
    #[serde(
        deserialize_with = "crate::identity::group_bounds::map::<_,_,_,{crate::config::GROUP_HISTORY_LIMIT}>"
    )]
    records: BTreeMap<Hash, Record>,
    #[serde(skip)]
    roster_cache: std::sync::OnceLock<BTreeMap<EndpointId, Nonce>>,
}
#[derive(Default)]
struct Checked {
    ancestors: BTreeSet<Hash>,
    depth: usize,
}
type History = BTreeMap<Hash, Checked>;
pub(crate) fn consent(
    origin: Origin,
    inviter: EndpointId,
    peer: EndpointId,
    seat: Nonce,
    head: Hash,
) -> Result<Vec<u8>> {
    bytes(&(
        b"tsunagi/group/accept/v1",
        origin,
        inviter,
        peer,
        seat,
        head,
    ))
}

impl Book {
    pub(crate) fn solo(device: EndpointId) -> Self {
        Self {
            origin: Origin {
                founder: device,
                nonce: rand::random(),
            },
            records: BTreeMap::new(),
            roster_cache: Default::default(),
        }
    }
    fn signed(&self, op: &Operation) -> Result<Vec<u8>> {
        bytes(&(b"tsunagi/group/edit/v1", self.origin, op))
    }
    fn tips(&self) -> Vec<Hash> {
        let parents: BTreeSet<_> = self
            .records
            .values()
            .flat_map(|r| r.op.parents.iter().copied())
            .collect();
        self.records
            .keys()
            .filter(|h| !parents.contains(*h))
            .copied()
            .collect()
    }
    fn head(&self, tips: &[Hash]) -> Result<Hash> {
        Ok(Sha256::digest(bytes(&(self.origin, tips))?).into())
    }
    pub(crate) fn digest(&self) -> Result<Hash> {
        self.head(&self.tips())
    }
    fn verify(&self) -> Result<History> {
        if self.records.len() > crate::config::GROUP_HISTORY_LIMIT {
            return Err(reject("Group history limit reached"));
        }
        let mut history = History::new();
        while history.len() != self.records.len() {
            let before = history.len();
            for (id, r) in &self.records {
                if history.contains_key(id) || !r.op.parents.iter().all(|p| history.contains_key(p))
                {
                    continue;
                }
                let op = &r.op;
                let msg = self.signed(op)?;
                if Hash::from(Sha256::digest(&msg)) != *id
                    || op.author.verify(&msg, &r.sig).is_err()
                    || !op.parents.windows(2).all(|p| p[0] < p[1])
                {
                    return Err(reject("Invalid group record"));
                }
                let mut ancestors = BTreeSet::new();
                let mut depth = 0;
                for p in &op.parents {
                    if let Some(node) = history.get(p) {
                        ancestors.extend(&node.ancestors);
                        ancestors.insert(*p);
                        depth = depth.max(node.depth + 1);
                    }
                }
                let roster = self.roster(&history, &ancestors);
                if roster.get(&op.author) != Some(&op.author_seat) {
                    return Err(reject("Group change from a nonmember"));
                }
                match &op.edit {
                    Edit::Add(sig) => {
                        if roster.contains_key(&op.peer)
                            || roster.len() >= crate::config::GROUP_MEMBER_LIMIT
                            || ancestors.len() + roster.len() + 2
                                > crate::config::GROUP_HISTORY_LIMIT
                            || op
                                .peer
                                .verify(
                                    &consent(
                                        self.origin,
                                        op.author,
                                        op.peer,
                                        op.seat,
                                        self.head(&op.parents)?,
                                    )?,
                                    sig,
                                )
                                .is_err()
                        {
                            return Err(reject("Invalid device admission"));
                        }
                    }
                    Edit::Remove(rotate)
                        if roster.get(&op.peer) != Some(&op.seat)
                            || rotate.len() > crate::config::GROUP_NETWORK_LIMIT =>
                    {
                        return Err(reject("Invalid device removal"));
                    }
                    Edit::Remove(_) => {}
                }
                history.insert(*id, Checked { ancestors, depth });
            }
            if before == history.len() {
                return Err(reject("Incomplete group history"));
            }
        }
        Ok(history)
    }
    fn roster(&self, history: &History, scope: &BTreeSet<Hash>) -> BTreeMap<EndpointId, Nonce> {
        let mut ids: Vec<_> = scope.iter().collect();
        ids.sort_by_key(|id| (history.get(*id).map(|h| h.depth), **id));
        let mut admissions = BTreeSet::from([(self.origin.founder, self.origin.nonce)]);
        let mut members = BTreeMap::from([(self.origin.founder, self.origin.nonce)]);
        let removals: Vec<_> = ids
            .iter()
            .filter_map(|id| {
                let r = self.records.get(*id)?;
                matches!(r.op.edit, Edit::Remove(_)).then_some((**id, r))
            })
            .collect();
        for id in ids {
            let Some(r) = self.records.get(id) else {
                continue;
            };
            let op = &r.op;
            if let Edit::Add(_) = op.edit {
                // A removed device cannot backdate a new admission. Preserve
                // the admissions already observed by its remover.
                if admissions.contains(&(op.author, op.author_seat))
                    && !removals.iter().any(|(cut, r)| {
                        (r.op.peer, r.op.seat) == (op.author, op.author_seat)
                            && !history.get(cut).is_some_and(|h| h.ancestors.contains(id))
                    })
                {
                    admissions.insert((op.peer, op.seat));
                    members.insert(op.peer, op.seat);
                }
            }
        }
        for (_, r) in removals {
            if members.get(&r.op.peer) == Some(&r.op.seat) {
                members.remove(&r.op.peer);
            }
        }
        members
    }
    pub(crate) fn members(&self) -> Result<BTreeMap<EndpointId, Nonce>> {
        if let Some(view) = self.roster_cache.get() {
            return Ok(view.clone());
        }
        let history = self.verify()?;
        let members = self.roster(&history, &history.keys().copied().collect());
        if members.len() > crate::config::GROUP_MEMBER_LIMIT {
            return Err(reject("Too many devices in group"));
        }
        let _ = self.roster_cache.set(members.clone());
        Ok(members)
    }
    pub(crate) fn devices(&self) -> impl Iterator<Item = EndpointId> + '_ {
        std::iter::once(self.origin.founder).chain(
            self.records
                .values()
                .filter(|r| matches!(r.op.edit, Edit::Add(_)))
                .map(|r| r.op.peer),
        )
    }
    pub(crate) fn knew(&self, peer: EndpointId) -> bool {
        self.devices().any(|id| id == peer)
    }
    pub(crate) fn merge(&mut self, other: &Self) -> Result<()> {
        if self.origin != other.origin {
            return Err(reject("Devices belong to different groups"));
        }
        if self.records.keys().eq(other.records.keys()) {
            return Ok(());
        }
        let mut merged = self.clone();
        merged.roster_cache.take();
        merged.records.extend(other.records.clone());
        merged.members()?;
        *self = merged;
        Ok(())
    }
    fn append(
        &mut self,
        key: &DeviceIdentity,
        peer: EndpointId,
        seat: Nonce,
        edit: Edit,
    ) -> Result<()> {
        let author = key.endpoint_id();
        let author_seat = *self
            .members()?
            .get(&author)
            .ok_or_else(|| reject("This device has left the group"))?;
        let op = Operation {
            author,
            author_seat,
            peer,
            seat,
            parents: self.tips(),
            edit,
        };
        let msg = self.signed(&op)?;
        let hash = Sha256::digest(&msg).into();
        self.roster_cache.take();
        self.records.insert(
            hash,
            Record {
                op,
                sig: key.sign(&msg),
            },
        );
        if let Err(e) = self.members() {
            self.records.remove(&hash);
            return Err(e);
        }
        Ok(())
    }
    pub(crate) fn admit(
        &mut self,
        key: &DeviceIdentity,
        peer: EndpointId,
        seat: Nonce,
        sig: Signature,
    ) -> Result<()> {
        self.append(key, peer, seat, Edit::Add(sig))
    }
    pub(crate) fn replacements(&self) -> BTreeMap<crate::NetworkId, crate::NetworkId> {
        self.records
            .values()
            .filter_map(|r| {
                if let Edit::Remove(v) = &r.op.edit {
                    Some(v)
                } else {
                    None
                }
            })
            .flatten()
            .copied()
            .collect()
    }
    pub(crate) fn remove(
        &mut self,
        key: &DeviceIdentity,
        peer: EndpointId,
        replacements: Vec<(crate::NetworkId, crate::NetworkId)>,
    ) -> Result<()> {
        let seat = *self
            .members()?
            .get(&peer)
            .ok_or_else(|| reject("Device is no longer in this group"))?;
        self.append(key, peer, seat, Edit::Remove(replacements))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    fn add(book: &mut Book, by: &DeviceIdentity, to: &DeviceIdentity) -> Nonce {
        let nonce = rand::random();
        let signature = to.sign(
            &consent(
                book.origin,
                by.endpoint_id(),
                to.endpoint_id(),
                nonce,
                book.digest().unwrap(),
            )
            .unwrap(),
        );
        book.admit(by, to.endpoint_id(), nonce, signature).unwrap();
        nonce
    }
    #[test]
    fn concurrent_grant_by_a_removed_device_cannot_reopen_access() {
        let a = DeviceIdentity::generate();
        let b = DeviceIdentity::generate();
        let c = DeviceIdentity::generate();
        let mut current = Book::solo(a.endpoint_id());
        add(&mut current, &a, &b);
        let mut stale = current.clone();
        add(&mut stale, &b, &c);
        current.remove(&a, b.endpoint_id(), vec![]).unwrap();
        current.merge(&stale).unwrap();
        stale.merge(&current).unwrap();
        assert_eq!(current.members().unwrap(), stale.members().unwrap());
        assert_eq!(current.members().unwrap().len(), 1);
        add(&mut current, &a, &b);
        assert!(!current.members().unwrap().contains_key(&c.endpoint_id()));
    }
    #[test]
    fn consent_is_bound_to_the_target_device_nonce_and_roster() {
        let a = DeviceIdentity::generate();
        let b = DeviceIdentity::generate();
        let mut book = Book::solo(a.endpoint_id());
        let nonce = rand::random();
        let sig = a.sign(
            &consent(
                book.origin,
                a.endpoint_id(),
                b.endpoint_id(),
                nonce,
                book.digest().unwrap(),
            )
            .unwrap(),
        );
        assert!(book.admit(&a, b.endpoint_id(), nonce, sig).is_err());
        assert_eq!(book.members().unwrap().len(), 1);
    }
}
