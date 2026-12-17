//! Android supplies only the packages whose signing identity and protocol match.
use tsunagi::identity::Plugins;

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Installed {
    pub vpn: bool,
    pub needs_consent: bool,
    pub airs: bool,
    pub renshi: bool,
}

impl Installed {
    pub fn from_mask(mask: i32) -> Self {
        Self {
            vpn: mask & 1 != 0,
            needs_consent: mask & 8 != 0,
            airs: mask & 2 != 0,
            renshi: mask & 4 != 0,
        }
    }

    pub fn packages(self) -> Plugins {
        Plugins {
            vpn: self.vpn,
            airs: self.airs,
        }
    }

    pub fn effective(self, saved: Plugins) -> Plugins {
        let mut active = saved.available(self.packages());
        active.vpn &= !self.needs_consent;
        active
    }

    pub fn renshi_blocker(self, saved: Plugins) -> Option<&'static str> {
        if !self.renshi {
            Some("Requires the Renshi plugin")
        } else if !self.vpn {
            Some("Requires the VPN plugin")
        } else if self.needs_consent {
            Some("Allow VPN to use Renshi")
        } else if !saved.vpn {
            Some("Enable VPN to use Renshi")
        } else {
            None
        }
    }
}
