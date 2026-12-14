//! Private application protocols between admitted devices, independent of any VPN.
use crate::{Agent, BoxFuture, Result};
use iroh::EndpointId;

/// Authenticated caller. The group label is derived from the signed roster's genesis.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupPeer {
    /// Device key authenticated by iroh.
    pub device: EndpointId,
    /// Stable owner group, shared across device additions and removals.
    pub group: [u8; 32],
}

/// A local application's bounded request protocol and optional reconciliation hook.
/// Persistent application data still needs signed versions and deletion records.
/// Keep backend and platform credentials on the device that owns them.
pub trait GroupService: std::fmt::Debug + Send + Sync + 'static {
    /// Stable lowercase ASCII namespace.
    fn protocol(&self) -> &'static str;
    /// Application wire schema, independent of the software release.
    fn wire_version(&self) -> u16;
    /// Handle one authenticated request. The core treats both bodies as opaque bytes.
    fn receive<'a>(&'a self, _peer: GroupPeer, _body: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>>> {
        Box::pin(async {
            Err(crate::identity::group_book::reject(
                "Unsupported service request",
            ))
        })
    }
    /// Reconcile while the peer is online, including after an offline interval.
    fn synchronize<'a>(&'a self, _agent: &'a Agent, _peer: GroupPeer) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}
