//! Public device-group management values for a local control client.
use iroh::EndpointId;
use serde::{Deserialize, Serialize};

/// Short-lived local pairing credential. Debug output never contains the code.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize, zeroize::ZeroizeOnDrop)]
pub struct PairingCode(#[serde(deserialize_with = "crate::identity::group_bounds::name")] String);
impl std::fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairingCode(<redacted>)")
    }
}
impl PairingCode {
    /// Validate typed, pasted or scanned text and normalize its formatting.
    pub fn parse(text: &str) -> crate::Result<Self> {
        if text.len() > 64 {
            return Err(super::group_book::reject("Invalid pairing code"));
        }
        let flat = text.trim().to_ascii_uppercase().replace(['-', ' '], "");
        if flat.len() != 24
            || !flat.is_ascii()
            || !flat[..8].bytes().all(|c| c.is_ascii_hexdigit())
            || data_encoding::BASE32_NOPAD
                .decode(&flat.as_bytes()[8..])
                .is_err()
        {
            return Err(super::group_book::reject(
                "Enter the 24-character pairing code",
            ));
        }
        Ok(Self(
            (0..24)
                .step_by(4)
                .map(|i| &flat[i..i + 4])
                .collect::<Vec<_>>()
                .join("-"),
        ))
    }
    pub(crate) fn new(device: EndpointId) -> crate::Result<Self> {
        let token = data_encoding::BASE32_NOPAD.encode(&rand::random::<[u8; 10]>());
        Self::parse(&format!("{}{token}", Self::tag(device, &token)))
    }
    fn tag(device: EndpointId, token: &str) -> String {
        use sha2::{Digest, Sha256};
        let digest = Sha256::new()
            .chain_update(b"tsunagi/group/code/v1")
            .chain_update(token)
            .chain_update(device.as_bytes())
            .finalize();
        hex::encode_upper(&digest[..4])
    }
    pub(crate) fn identifies(&self, device: EndpointId) -> bool {
        let flat = self.0.replace('-', "");
        flat.get(8..)
            .is_some_and(|token| flat.starts_with(&Self::tag(device, token)))
    }
    /// Value for an explicit clipboard or QR export.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// One device, identified by its authenticated endpoint key across networks.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GroupDevice {
    /// Persistent device key.
    pub id: EndpointId,
    /// Last observed display name.
    pub name: String,
    /// A current authenticated session exists.
    pub online: bool,
}

/// An offer addressed to a specific device. Its nonce identifies this offer across retries.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GroupInvite {
    /// Devices in the roster that the recipient is being asked to trust.
    pub recipients: Vec<GroupDevice>,
    /// Random per-invitation nonce.
    pub nonce: [u8; 16],
    /// The other endpoint.
    pub device: GroupDevice,
    /// Whether this device can accept the offer.
    pub incoming: bool,
}

/// Local management view, including the ephemeral code issued by this device.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGroup {
    /// Other devices in the same group, including those currently offline.
    pub members: Vec<GroupDevice>,
    /// Pending incoming and outgoing invitations.
    pub invites: Vec<GroupInvite>,
    /// Compatible authenticated peers eligible for a new invitation.
    pub candidates: Vec<GroupDevice>,
    /// Networks configured under any local profile, selectable for replacement.
    pub networks: Vec<(crate::NetworkId, String)>,
    /// Code issued by this device and its Unix expiration time.
    pub code: Option<(PairingCode, u64)>,
}

/// Explicit local actions on devices. Accept and dismiss target an exact invitation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupAction {
    /// Read public group information.
    List,
    /// Send an offer to this device.
    Invite(EndpointId),
    /// Accept an outstanding offer.
    Accept(EndpointId, [u8; 16]),
    /// Decline an incoming offer or cancel an outgoing one.
    Dismiss(EndpointId, [u8; 16]),
    /// End group synchronization with this device.
    Unlink(EndpointId),
    /// End synchronization and replace exactly these network credentials.
    Revoke(EndpointId, Vec<crate::NetworkId>),
    /// Leave the current device group.
    Leave,
    /// Generate a single-use invitation valid for five minutes.
    CreateCode,
    /// Cancel the current code.
    CancelCode,
    /// Request a group invitation from a known device using a code.
    UseCode(PairingCode),
}
