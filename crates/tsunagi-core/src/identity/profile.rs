//! A profile signs for this device in one network. Its private key stays in the agent.
use iroh::{EndpointId, SecretKey, Signature};
use serde::{Deserialize, Serialize};

/// Public information about a locally configured profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileInfo {
    /// Persistent public identity, independent of the device transport key.
    pub id: EndpointId,
    /// Display name synchronized across paired devices.
    pub name: String,
}

/// Complete local switcher state, containing only public information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profiles {
    /// Active signing identity.
    pub active: EndpointId,
    /// All available choices.
    pub entries: Vec<ProfileInfo>,
}

/// Operations available to callers with access to local agent management.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProfileAction {
    /// Read the list without changing the agent.
    List,
    /// Activate a known profile by its exact public key.
    Select(EndpointId),
    /// Create a new profile and make it active.
    Create(String),
    /// Delete this signing profile throughout the paired device group.
    Delete(EndpointId),
    /// Rename across paired devices without replacing the signing identity.
    Rename(EndpointId, String),
}

impl Profiles {
    pub(crate) fn needs_switch(&self, action: &ProfileAction) -> crate::Result<bool> {
        let reason = match action {
            ProfileAction::List => return Ok(false),
            ProfileAction::Rename(id, _) if !self.entries.iter().any(|e| e.id == *id) => {
                "Unknown profile"
            }
            ProfileAction::Rename(_, name)
                if name.trim().is_empty()
                    || name.len() > 96
                    || name.chars().any(char::is_control) =>
            {
                "Choose a profile name of 1–96 bytes without control characters"
            }
            ProfileAction::Rename(id, name)
                if self
                    .entries
                    .iter()
                    .any(|e| e.id != *id && e.name.eq_ignore_ascii_case(name.trim())) =>
            {
                "A profile with that name already exists"
            }
            ProfileAction::Rename(..) => return Ok(false),
            ProfileAction::Select(id) if self.entries.iter().any(|e| e.id == *id) => {
                return Ok(self.active != *id);
            }
            ProfileAction::Select(_) => "Unknown profile",
            ProfileAction::Delete(id) if !self.entries.iter().any(|e| e.id == *id) => {
                "Unknown profile"
            }
            ProfileAction::Delete(_) if self.entries.len() == 1 => {
                "Create another profile before deleting your last one"
            }
            ProfileAction::Delete(id) => return Ok(*id == self.active),
            ProfileAction::Create(name)
                if name.trim().is_empty()
                    || name.len() > 96
                    || name.chars().any(char::is_control) =>
            {
                "Choose a profile name of 1–96 bytes without control characters"
            }
            ProfileAction::Create(name)
                if self
                    .entries
                    .iter()
                    .any(|e| e.name.eq_ignore_ascii_case(name.trim())) =>
            {
                "A profile with that name already exists"
            }
            ProfileAction::Create(_) if self.entries.len() >= 64 => "Profile limit reached (64)",
            ProfileAction::Create(_) => return Ok(true),
        };
        Err(crate::Error::Rejected {
            reason: reason.into(),
        })
    }
}
fn binding(network: crate::NetworkId, device: EndpointId) -> Vec<u8> {
    [
        b"tsunagi/profile-device/v1\0".as_slice(),
        network.as_bytes(),
        device.as_bytes(),
    ]
    .concat()
}

/// Versioned, fixed-size public attestation for a device in one network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileBinding(pub(crate) [u8; 97]);

impl ProfileBinding {
    pub(crate) fn sign(key: &SecretKey, network: crate::NetworkId, device: EndpointId) -> Self {
        let mut data = [0; 97];
        data[0] = 1;
        data[1..33].copy_from_slice(key.public().as_bytes());
        data[33..].copy_from_slice(&key.sign(&binding(network, device)).to_bytes());
        Self(data)
    }

    pub(crate) fn verified(
        &self,
        network: crate::NetworkId,
        device: EndpointId,
    ) -> Option<EndpointId> {
        if self.0[0] != 1 {
            return None;
        }
        let signer = EndpointId::from_bytes(self.0[1..33].try_into().ok()?).ok()?;
        let signature = Signature::from_bytes(self.0[33..].try_into().ok()?);
        signer.verify(&binding(network, device), &signature).ok()?;
        Some(signer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn attestation_is_bound_to_the_device_network_and_format() {
        let key = SecretKey::generate();
        let device = SecretKey::generate().public();
        let net = crate::NetworkId::from_bytes([1; 32]);
        let mut proof = ProfileBinding::sign(&key, net, device);
        assert_eq!(proof.verified(net, device), Some(key.public()));
        assert_eq!(proof.verified(net, key.public()), None);
        assert_eq!(
            proof.verified(crate::NetworkId::from_bytes([2; 32]), device),
            None
        );
        proof.0[40] ^= 1;
        assert_eq!(proof.verified(net, device), None);
    }
}
