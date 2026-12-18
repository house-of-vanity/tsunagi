//! Private application protocols between admitted devices, independent of any VPN.
use crate::{Agent, BoxFuture, Result};
use iroh::EndpointId;

/// Local plugin namespace, independent of which devices run it. Activation
/// preferences in identity::Plugins stay local and keep their original codec.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plugin(pub &'static str);

/// A library, model or other object. Several authenticated devices can offer
/// the same resource. Its identity never grants permission to access it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Resource {
    /// Application owning the identifier.
    pub plugin: Plugin,
    /// Stable identifier assigned by the application.
    pub id: [u8; 32],
}

/// A plugin may run several roles on one device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Consumes a resource.
    Client,
    /// Provides a resource.
    Server(Resource),
}

/// Result of resolving a client's current resource.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selection {
    /// No eligible server. Keep an existing preference and pending work.
    Offline,
    /// Several distinct resources require an explicit choice.
    Ambiguous,
    /// One eligible resource. The plugin selects its transport separately.
    Selected(Resource),
}

impl Plugin {
    /// Scope a resource to this application.
    pub const fn resource(self, id: [u8; 32]) -> Resource {
        Resource { plugin: self, id }
    }

    /// Resolve already authenticated offers. Neither arrival order nor another
    /// device disappearing can redirect a saved subscription.
    pub fn select(
        self,
        saved: Option<Resource>,
        offers: impl IntoIterator<Item = Role>,
    ) -> Selection {
        let mut result = Selection::Offline;
        for offer in offers {
            let Role::Server(resource) = offer else {
                continue;
            };
            if resource.plugin != self || saved.is_some_and(|s| s != resource) {
                continue;
            }
            if matches!(result, Selection::Selected(old) if old != resource) {
                return Selection::Ambiguous;
            }
            result = Selection::Selected(resource);
        }
        result
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_selects_a_library_not_a_device_or_an_unrelated_plugin() {
        let photos = Plugin("photos");
        let a = photos.resource([1; 32]);
        let b = photos.resource([2; 32]);
        let other = Plugin("other").resource(a.id);
        assert_eq!(
            photos.select(None, [Role::Client, Role::Server(other)]),
            Selection::Offline
        );
        assert_eq!(
            photos.select(None, [Role::Server(a), Role::Server(a)]),
            Selection::Selected(a)
        );
        for offers in [
            [Role::Server(a), Role::Server(b)],
            [Role::Server(b), Role::Server(a)],
        ] {
            assert_eq!(photos.select(None, offers), Selection::Ambiguous);
            assert_eq!(photos.select(Some(a), offers), Selection::Selected(a));
        }
        assert_eq!(
            photos.select(Some(a), [Role::Server(b)]),
            Selection::Offline
        );
        assert_eq!(
            photos.select(Some(other), [Role::Server(a)]),
            Selection::Offline
        );
    }
}
