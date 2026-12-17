//! Composition root of the desktop and Android interfaces.
pub use tsunagi_airs_ui::{ai, chat, panel as airs};
pub use tsunagi_ui_kit::{app_fonts, deck, notifications, widgets};
pub use tsunagi_vpn_ui::{
    client, devices, format, home, listeners, monitor, panel as vpn, stats, vip,
};
pub mod about;
pub mod pairing;
#[cfg(test)]
mod presentation_tests;
pub mod profiles;

/// Persistent, compiled-in UI extensions shared by the desktop and phone shells.
#[derive(Default)]
pub struct Extensions {
    available: tsunagi::identity::Plugins,
    renshi: Option<bool>,
    extras: Vec<(
        &'static deck::Manifest,
        Box<dyn deck::PluginUi + Send + Sync>,
    )>,
}

impl Extensions {
    /// Update the platform inventory without changing the saved choices.
    pub fn set_available(&mut self, available: tsunagi::identity::Plugins, renshi: Option<bool>) {
        self.available = available;
        self.renshi = renshi;
    }

    pub(crate) fn missing(&self) -> impl Iterator<Item = &'static str> + '_ {
        INSTALLED
            .iter()
            .filter(|(id, _)| !self.available.enabled(*id))
            .map(|(_, m)| m.name)
            .chain((self.renshi == Some(false)).then_some("Renshi"))
    }

    pub(crate) fn has_renshi(&self) -> bool {
        self.renshi == Some(true)
    }

    /// Mount an enabled extension once. Namespaces must be unique.
    pub fn register(
        &mut self,
        manifest: &'static deck::Manifest,
        view: Box<dyn deck::PluginUi + Send + Sync>,
    ) -> bool {
        if manifest.id.is_empty()
            || view.id() != manifest.id
            || INSTALLED.iter().any(|(_, m)| m.id == manifest.id)
            || self.extras.iter().any(|(m, _)| m.id == manifest.id)
        {
            return false;
        }
        self.extras.push((manifest, view));
        true
    }

    /// Remove an extension and its toolbar commands. Its windows close on the next frame.
    pub fn unregister(&mut self, id: &str) {
        self.extras.retain(|(m, _)| m.id != id);
    }

    /// Built-in platform adapters borrow the current frame. Other plugins retain their state.
    pub fn mounted<'a>(
        &'a mut self,
        subscriptions: tsunagi::identity::Plugins,
        airs: &'a mut dyn deck::PluginUi,
        vpn: &'a mut dyn deck::PluginUi,
    ) -> Vec<&'a mut dyn deck::PluginUi> {
        let mut mounted: Vec<_> = [(subscriptions.airs, airs), (subscriptions.vpn, vpn)]
            .into_iter()
            .filter_map(|(enabled, view)| enabled.then_some(view))
            .collect();
        for (_, view) in &mut self.extras {
            mounted.push(view.as_mut());
        }
        mounted
    }
    /// Describe the installed UI and the activation state reported by this device.
    pub fn inventory(
        &self,
        subscriptions: Option<tsunagi::identity::Plugins>,
    ) -> impl Iterator<Item = (&'static deck::Manifest, Option<bool>)> + '_ {
        INSTALLED
            .iter()
            .filter(|(id, _)| self.available.enabled(*id))
            .map(move |(id, manifest)| (*manifest, subscriptions.map(|s| s.enabled(*id))))
            .chain(
                self.extras
                    .iter()
                    .map(move |(manifest, _)| (*manifest, subscriptions.map(|_| true))),
            )
    }

    /// Paint toolbar commands in the same slots on desktop and Android.
    pub fn toolbar(
        &self,
        ui: &mut egui::Ui,
        plugins: tsunagi::identity::Plugins,
        deck: &mut deck::Deck,
    ) {
        for (id, manifest) in INSTALLED {
            if plugins.enabled(*id) {
                deck.toolbar(ui, manifest);
            }
        }
        for (manifest, _) in &self.extras {
            deck.toolbar(ui, manifest);
        }
    }
}

/// Built-in plugin manifests and their runtime subscription switches.
pub const INSTALLED: &[(tsunagi::identity::Plugin, &deck::Manifest)] = &[
    (tsunagi::identity::Plugin::Vpn, &vpn::MANIFEST),
    (tsunagi::identity::Plugin::Airs, &airs::MANIFEST),
];
