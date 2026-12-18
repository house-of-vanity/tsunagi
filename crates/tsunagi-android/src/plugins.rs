//! Android supplies only the packages whose signing identity and protocol match.
use tsunagi::identity::Plugins;
use tsunagi::mesh::Role;

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Installed {
    pub vpn: bool,
    pub needs_consent: bool,
    pub airs: bool,
    pub renshi: Option<Role>,
}

impl Installed {
    pub fn from_mask(mask: i32) -> Self {
        Self {
            vpn: mask & 1 != 0,
            needs_consent: mask & 8 != 0,
            airs: mask & 2 != 0,
            renshi: (mask & 4 != 0).then_some(Role::Client),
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

    pub fn renshi_blocker(self) -> Option<&'static str> {
        self.renshi
            .is_none()
            .then_some("Requires the Renshi plugin")
    }
}
