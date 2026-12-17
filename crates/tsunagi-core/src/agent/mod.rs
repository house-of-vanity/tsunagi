//! The agent runtime.
//!
//! An [`Agent`] owns one persistent identity, one iroh endpoint, one state
//! directory and any number of networks. It is started explicitly with
//! [`Agent::spawn`] and stopped explicitly with [`Agent::shutdown`]; it starts
//! no runtime of its own, installs no global logger, handles no signals and
//! never calls `process::exit`. Several agents can therefore run side by side in
//! one process, which is exactly what the integration tests do.
//!
//! # Local readiness
//!
//! [`Agent::spawn`] returns as soon as the local agent is ready. It never waits
//! for other participants to appear or for a relay to become reachable.
//!
//! # Failure containment
//!
//! A bad signature, a wrong secret, a malformed frame or an unknown version
//! rejects that message or that session. It never stops another network and
//! never stops the agent. There is no global, irreversible error flag.

mod ai;
mod ai_mesh;
mod events;
pub(crate) mod group;
mod network;
mod session;
mod shutdown;
mod speed;
mod status;

pub use events::Event;
pub use status::{
    AgentStatus, CandidateStatus, DATA_CONNECTING, DATA_DISABLED, DataPath, HostnameConflict,
    MemberStatus, NetworkMetrics, NetworkState, NetworkStatus, OverlayStatus, PeerStatus,
    RangeConflict,
};

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use iroh::{EndpointAddr, EndpointId};
use tokio::sync::{Mutex, RwLock, broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::BoxFuture;
use crate::config::{AgentConfig, Limits};
use crate::dataplane::transport::PacketTransport;
use crate::dataplane::transport::iroh_link::{IrohTransport, TransportContext};
use crate::dataplane::{PacketSink, PluginContext, PluginRequest};
use crate::error::{Error, Result};
use crate::identity::{DeviceIdentity, NetworkId, NetworkKeys, NetworkName, NetworkSecret};
use crate::net::EndpointAdapter;
use crate::overlay::PacketCarrier;
use crate::proto::handshake;
use crate::proto::message::ControlMessage;
use crate::state::Ipv4Range;
use crate::storage::{CacheOutcome, Storage};

use crate::task::{TASK_GRACE, wind_down};
use network::{InboundSession, NetCommand, NetworkHandle, RuntimeParams};
use shutdown::Shutdown;

/// Summary of a configured network, whether or not it is running.
#[derive(Debug, Clone)]
pub struct ConfiguredNetwork {
    /// Enabled local data-plane protocols, in preference order.
    pub protocols: Vec<String>,
    /// Saved local broadcast participation.
    pub broadcast: bool,
    /// Public network identifier.
    pub network_id: NetworkId,
    /// Network name.
    pub name: NetworkName,
    /// Whether it is activated automatically at startup.
    pub auto_start: bool,
    /// Whether it is currently running.
    pub active: bool,
}

/// A durable version-scoped cleanup, not an identity ban.
#[derive(Debug, Clone)]
pub struct ForgetNodeOutcome {
    /// Identity whose observed claim was retired.
    pub target: EndpointId,
    /// The retired claim version; future signed claims remain admissible.
    pub record_version: u64,
    /// Authenticated peers to which cleanup was queued immediately.
    pub peers_told: usize,
}

/// A running agent.
///
/// Cloning gives another handle to the same agent.
#[derive(Debug, Clone)]
pub struct Agent {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    config: AgentConfig,
    speed: speed::SpeedTests,
    group: group::Runtime,
    ai_host: std::sync::OnceLock<Arc<dyn crate::ai::AiHost>>,
    ai_permits: Arc<tokio::sync::Semaphore>,
    limits: Arc<Limits>,
    storage: Storage,
    identity: DeviceIdentity,
    adapter: EndpointAdapter,
    /// Behind a lock because it can be changed while the agent runs.
    hostname: std::sync::RwLock<String>,
    events: broadcast::Sender<Event>,
    networks: RwLock<HashMap<NetworkId, NetworkHandle>>,
    shutdown: Shutdown,
    /// Serialises start, stop, switching and conflict cleanup, including teardown.
    lifecycle: Arc<Mutex<()>>,
    range_changed: watch::Sender<()>,
    roster_changed: watch::Sender<()>,
    range_task: std::sync::Mutex<Option<JoinHandle<()>>>,
    accept_task: std::sync::Mutex<Option<JoinHandle<()>>>,
    plugin_task: std::sync::Mutex<Option<JoinHandle<()>>>,
    transport: std::sync::OnceLock<Arc<dyn PacketTransport>>,
    /// Who holds which overlay address, across every network.
    routes: Arc<crate::overlay::RoutingTable>,
    /// The one interface, when the agent was given a way to make one.
    interface: std::sync::OnceLock<Arc<crate::overlay::Interface>>,
}

impl Inner {
    /// Called under the lifecycle lock after startup: an initially
    /// control-only agent creates its one interface on first enablement.
    async fn ensure_interface(self: &Arc<Self>) {
        if !self.plugins().vpn || self.interface.get().is_some() {
            return;
        }
        if let Some(factory) = self.config.tun_factory.clone() {
            let carrier = Arc::new(Carrier(Arc::downgrade(self))) as Arc<dyn PacketCarrier>;
            match crate::overlay::Interface::start(
                factory,
                self.config.interface_name.clone(),
                self.config.interface_mtu,
                Arc::clone(&self.routes),
                carrier,
            )
            .await
            {
                Ok(interface) => {
                    if interface.on_host() {
                        self.adapter.exclude_interface(interface.name());
                    }
                    for carrier in &self.config.carriers {
                        carrier.on_interface_ready(interface.name());
                    }
                    let _ = self.interface.set(Arc::new(interface));
                }
                Err(err) => {
                    let _ = self.events.send(Event::PluginError {
                        network: NetworkId::from_bytes([0u8; 32]),
                        protocol: "overlay".into(),
                        reason: err.to_string(),
                    });
                }
            }
        }
    }

    /// The name this agent currently answers to.
    fn read_hostname(&self) -> String {
        match self.hostname.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Replaces it. Only [`Agent::set_hostname`] does this.
    fn write_hostname(&self, hostname: String) {
        match self.hostname.write() {
            Ok(mut guard) => *guard = hostname,
            Err(poisoned) => *poisoned.into_inner() = hostname,
        }
    }
}

/// Routes an outbound packet to whichever protocol can carry it.
///
/// Holds a weak reference: the interface belongs to the agent, and a strong
/// one here would keep the agent alive for as long as its own interface.
struct Carrier(Weak<Inner>);

impl std::fmt::Debug for Carrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Carrier")
    }
}

impl std::fmt::Debug for Sink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sink")
    }
}

impl PacketCarrier for Carrier {
    fn carry(&self, route: crate::overlay::Route, packet: bytes::Bytes) -> bool {
        let Some(inner) = self.0.upgrade() else {
            return false;
        };
        if !inner.plugins().vpn {
            return false;
        }
        // Every routed IP packet enters the same internal cipher, whatever
        // physical carrier currently supplies the logical peer link.
        inner
            .config
            .tunnel
            .as_ref()
            .is_some_and(|tunnel| tunnel.carry(route.network, route.peer, packet))
    }
}

/// Writes a packet a protocol decrypted to the interface.
struct Sink(Weak<Inner>);

impl PacketSink for Sink {
    fn deliver<'a>(
        &'a self,
        network: NetworkId,
        peer: EndpointId,
        packet: bytes::Bytes,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Some(inner) = self.0.upgrade() else {
                return;
            };
            if !inner.plugins().vpn {
                return;
            }
            if speed::receive_packet(&inner, network, peer, &packet) {
                return;
            }
            let Some(interface) = inner.interface.get() else {
                return;
            };
            // The rejection is already counted on the interface; there is
            // nothing useful to do with it here.
            let _ = interface.deliver(network, peer, packet).await;
        })
    }
}

/// Answers the data plane transport's questions about the agent.
///
/// Holds a weak reference for the same reason as [`Carrier`]: the transport
/// lives inside the agent, so a strong one would be a cycle and the agent —
/// with its open databases and its directory lock — would never be released.
#[derive(Debug)]
struct TransportCtx(Weak<Inner>);

impl crate::dataplane::transport::ControlSender for TransportCtx {
    fn send<'a>(
        &'a self,
        network: NetworkId,
        peer: EndpointId,
        protocol: &'a str,
        payload: crate::proto::message::TransportPayload,
    ) -> crate::BoxFuture<'a, std::result::Result<(), crate::dataplane::transport::TransportError>>
    {
        Box::pin(async move {
            let inner = self
                .0
                .upgrade()
                .ok_or(crate::dataplane::transport::TransportError::Closed)?;
            Agent { inner }
                .send(
                    network,
                    peer,
                    crate::proto::message::ControlMessage::Transport {
                        protocol: protocol.into(),
                        payload,
                    },
                )
                .await
                .map_err(|err| crate::dataplane::transport::TransportError::Other(err.to_string()))
        })
    }
}

impl TransportContext for TransportCtx {
    fn snapshot(&self) -> crate::BoxFuture<'_, HashMap<NetworkId, NetworkKeys>> {
        Box::pin(async move {
            let Some(inner) = self.0.upgrade() else {
                return HashMap::new();
            };
            inner
                .networks
                .read()
                .await
                .iter()
                .map(|(id, handle)| (*id, handle.keys.clone()))
                .collect()
        })
    }

    fn serves<'a>(&'a self, network: NetworkId, protocol: &'a str) -> crate::BoxFuture<'a, bool> {
        Box::pin(async move {
            let Some(inner) = self.0.upgrade() else {
                return false;
            };
            if !inner.plugins().vpn || !inner.networks.read().await.contains_key(&network) {
                return false;
            }
            inner
                .config
                .carriers
                .iter()
                .any(|plugin| plugin.protocol_id() == protocol)
        })
    }
}

impl Agent {
    /// Public profiles available on this device. The device transport ID is stable across switches.
    pub async fn profiles(&self) -> Result<crate::identity::Profiles> {
        self.inner.storage.profiles().await
    }

    /// Whether any profile has this network enabled, including parked profiles.
    pub async fn network_enabled_in_profiles(&self, network: NetworkId) -> Result<bool> {
        self.inner
            .storage
            .with_state(move |s| s.network_enabled_in_profiles(network))
            .await
    }

    /// Switch all network runtimes together. A disconnected management client
    /// cannot cancel the transition after the old profile has stopped.
    pub async fn change_profile(
        &self,
        action: crate::identity::ProfileAction,
    ) -> Result<crate::identity::Profiles> {
        use crate::identity::ProfileAction;
        if matches!(action, ProfileAction::List) {
            return self.profiles().await;
        }
        let agent = self.clone();
        tokio::spawn(async move {
            let _guard = agent.inner.lifecycle.lock().await;
            if agent.inner.shutdown.is_triggered() {
                return Err(Error::Stopped);
            }
            let current = agent.profiles().await?;
            if !current.needs_switch(&action)? {
                if matches!(action, ProfileAction::Delete(_) | ProfileAction::Rename(..)) {
                    let result = agent.inner.storage.select_profile(action).await?;
                    agent.inner.roster_changed.send_replace(());
                    agent.inner.group.wake.notify_one();
                    return Ok(result);
                }
                agent.resume_networks_locked().await?;
                return Ok(current);
            }
            let networks: Vec<_> = agent.inner.networks.read().await.keys().copied().collect();
            for id in networks {
                agent.stop_network_locked(id).await?;
            }
            let selected = agent.inner.storage.select_profile(action).await;
            // A failed transaction leaves the old profile selected. Restore its
            // networks as well, including on a storage failure during the switch.
            agent.resume_networks_locked().await?;
            agent.inner.roster_changed.send_replace(());
            agent.inner.group.wake.notify_one();
            selected
        })
        .await
        .map_err(|_| Error::Stopped)?
    }

    /// Start a fresh, independent observation interval for one local window.
    pub fn subscribe_traffic(
        &self,
    ) -> std::result::Result<crate::traffic::TrafficSubscription, String> {
        self.inner.routes.traffic.subscribe()
    }

    /// Atomically saves or removes a version-checked shared VIP draft.
    /// Every authenticated network member may edit any service.
    pub async fn save_vip(
        &self,
        network: NetworkId,
        config: crate::vip::VipConfig,
        expected: Option<String>,
        delete: bool,
    ) -> Result<Vec<crate::vip::VipStatus>> {
        let (reply, receive) = oneshot::channel();
        self.command(
            network,
            NetCommand::SaveVip {
                config,
                expected,
                delete,
                reply,
            },
        )
        .await?;
        receive.await.map_err(|_| Error::Stopped)?
    }
    /// Retires one offline member's observed claim without revoking membership.
    /// Every member has this right. The version must still match the selection.
    pub async fn forget_node(
        &self,
        network: NetworkId,
        peer: EndpointId,
        expected_version: u64,
    ) -> Result<ForgetNodeOutcome> {
        let _lifecycle = self.inner.lifecycle.lock().await;
        let (reply, receive) = oneshot::channel();
        self.command(
            network,
            NetCommand::ForgetNode {
                peer,
                expected_version,
                reply,
            },
        )
        .await?;
        receive.await.map_err(|_| Error::Stopped)?
    }
    fn effective_protocols(&self, saved: Option<&Vec<String>>) -> Vec<String> {
        if !self.plugins().vpn {
            return Vec::new();
        }
        saved
            .or(self.inner.config.default_protocols.as_ref())
            .cloned()
            .unwrap_or_else(|| {
                self.inner
                    .config
                    .carriers
                    .iter()
                    .map(|p| p.protocol_id().to_owned())
                    .collect()
            })
    }

    fn selected_carriers(
        &self,
        protocols: &[String],
    ) -> Vec<crate::dataplane::transport::SharedCarrier> {
        protocols
            .iter()
            .filter_map(|name| {
                self.inner
                    .config
                    .carriers
                    .iter()
                    .find(|p| p.protocol_id() == name)
                    .cloned()
            })
            .collect()
    }

    /// Saves and immediately applies a network's ordered local protocol set.
    /// An empty set disables data traffic while retaining control sessions.
    pub async fn set_protocols(&self, network_id: NetworkId, protocols: Vec<String>) -> Result<()> {
        crate::dataplane::validate_protocols(&protocols, self.inner.limits.max_capabilities)?;
        for name in &protocols {
            if !self
                .inner
                .config
                .carriers
                .iter()
                .any(|p| p.protocol_id() == name)
            {
                return Err(Error::InvalidProtocols(format!(
                    "this agent has no `{name}` plugin"
                )));
            }
        }
        let _lifecycle = self.inner.lifecycle.lock().await;
        if !self.plugins().vpn {
            return Err(Error::Rejected {
                reason: "Enable the VPN plugin first".into(),
            });
        }
        self.inner
            .storage
            .set_protocols(network_id, protocols.clone())
            .await?;
        if self.is_active(network_id).await {
            let (reply, receive) = oneshot::channel();
            if !protocols.is_empty() {
                self.inner.ensure_interface().await;
            }
            self.command(
                network_id,
                NetCommand::SetProtocols {
                    protocols,
                    interface: self.inner.interface.get().cloned(),
                    reply,
                },
            )
            .await?;
            receive.await.map_err(|_| Error::Stopped)?;
        }
        Ok(())
    }
    /// Starts an agent.
    ///
    /// Opens the state store (taking its ownership lock), restores the
    /// persistent device identity, binds the iroh endpoint and activates every
    /// configured network whose auto-start flag is set.
    pub async fn spawn(config: AgentConfig) -> Result<Self> {
        if let Some(protocols) = &config.default_protocols {
            crate::dataplane::validate_protocols(protocols, config.limits.max_capabilities)?;
            for name in protocols {
                if !config.carriers.iter().any(|p| p.protocol_id() == name) {
                    return Err(Error::InvalidProtocols(format!(
                        "this agent has no `{name}` plugin"
                    )));
                }
            }
        }
        let storage = Storage::open(&config.paths)?;
        let identity = storage.device_identity().await?;
        let group =
            group::Runtime::load(&storage, identity.endpoint_id(), config.installed_plugins)
                .await?;
        let adapter = EndpointAdapter::bind(&config, &identity).await?;

        let hostname = resolve_hostname(&config, &storage, identity.endpoint_id())?;
        storage.set_hostname(hostname.clone()).await?;
        let hostname = std::sync::RwLock::new(hostname);

        let (events, _) = broadcast::channel(config.limits.event_buffer);
        let limits = Arc::new(config.limits.clone());

        let (range_changed, range_updates) = watch::channel(());
        let inner = Arc::new(Inner {
            group,
            speed: speed::SpeedTests::default(),
            ai_host: Default::default(),
            ai_permits: Arc::new(tokio::sync::Semaphore::new(crate::config::AI_CONCURRENCY)),
            limits,
            storage,
            identity,
            adapter,
            hostname,
            events,
            networks: RwLock::new(HashMap::new()),
            shutdown: Shutdown::new(),
            lifecycle: Arc::new(Mutex::new(())),
            range_changed,
            roster_changed: watch::channel(()).0,
            range_task: std::sync::Mutex::new(None),
            accept_task: std::sync::Mutex::new(None),
            plugin_task: std::sync::Mutex::new(None),
            transport: std::sync::OnceLock::new(),
            routes: Arc::new(crate::overlay::RoutingTable::new()),
            interface: std::sync::OnceLock::new(),
            config,
        });

        if inner
            .config
            .default_protocols
            .as_ref()
            .is_none_or(|names| !names.is_empty())
        {
            inner.ensure_interface().await;
        }

        // The data plane rides on iroh too, which is where it gets hole
        // punching and relay fallback from. It is a separate ALPN and a
        // separate connection, so the two planes stay independent.
        let iroh_transport: Arc<dyn PacketTransport> = Arc::new(IrohTransport::new(
            inner.adapter.clone(),
            Arc::clone(&inner.limits),
            Arc::new(TransportCtx(Arc::downgrade(&inner))) as Arc<dyn TransportContext>,
        ));
        let transport: Arc<dyn PacketTransport> = if inner.config.custom_transports.is_empty() {
            iroh_transport
        } else {
            Arc::new(crate::dataplane::MultiPacketTransport::new(
                iroh_transport,
                inner.config.custom_transports.clone(),
            ))
        };
        transport.attach_control(Arc::new(TransportCtx(Arc::downgrade(&inner))));
        let _ = inner.transport.set(transport);

        if let CacheOutcome::Reset(reason) = inner.storage.cache_outcome().clone() {
            let _ = inner.events.send(Event::CacheReset { reason });
        }

        let accept = tokio::spawn(accept_loop(Arc::downgrade(&inner)));
        if let Ok(mut guard) = inner.accept_task.lock() {
            *guard = Some(accept);
        }

        // Plugins get a handle to ask for re-announcements and report errors.
        // A bounded queue keeps a noisy plugin from growing memory without
        // bound; overflow drops the request rather than stalling the plugin.
        if !inner.config.carriers.is_empty() || inner.config.tunnel.is_some() {
            let (plugin_tx, plugin_rx) = mpsc::channel(64);
            let sink = inner
                .config
                .tun_factory
                .as_ref()
                .map(|_| Arc::new(Sink(Arc::downgrade(&inner))) as Arc<dyn PacketSink>);
            let context =
                PluginContext::new(plugin_tx, inner.identity.endpoint_id(), sink, &inner.routes);
            if let Some(tunnel) = &inner.config.tunnel {
                tunnel.attach(context);
            }
            let task = tokio::spawn(plugin_request_loop(Arc::downgrade(&inner), plugin_rx));
            if let Ok(mut guard) = inner.plugin_task.lock() {
                *guard = Some(task);
            }
        }

        let agent = Self { inner };

        {
            let _guard = agent.inner.lifecycle.lock().await;
            agent.resume_networks_locked().await?;
        }
        let task = tokio::spawn(range_conflict_loop(
            Arc::downgrade(&agent.inner),
            range_updates,
        ));
        if let Ok(mut guard) = agent.inner.range_task.lock() {
            *guard = Some(task);
        }

        group::start(&agent);
        Ok(agent)
    }

    /// This device's persistent endpoint id.
    pub fn endpoint_id(&self) -> EndpointId {
        self.inner.identity.endpoint_id()
    }

    /// This endpoint's dialable address as iroh currently reports it.
    pub fn endpoint_addr(&self) -> EndpointAddr {
        self.inner.adapter.addr()
    }

    /// An address containing only the locally bound sockets.
    ///
    /// Handy when relays and address lookup are disabled and peers must be
    /// handed literal addresses, as in the test suite.
    pub fn local_addr(&self) -> EndpointAddr {
        self.inner.adapter.loopback_addr()
    }

    /// Delivers an inbound data plane link to the matching network runtime.
    pub async fn install_inbound_link(
        &self,
        inbound: crate::dataplane::transport::InboundLink,
    ) -> Result<()> {
        let network = inbound.network;
        let sender = {
            let networks = self.inner.networks.read().await;
            networks.get(&network).map(|handle| handle.commands.clone())
        };
        let Some(sender) = sender else {
            return Err(Error::NetworkNotActive(network));
        };
        sender
            .send(NetCommand::InboundLink(Box::new(inbound)))
            .await
            .map_err(|_| Error::NetworkNotActive(network))?;
        Ok(())
    }

    /// Signed state always wins over a default or an explicit proposal.
    async fn desired_range(&self, network: NetworkId) -> Result<Option<Ipv4Range>> {
        let records = self.inner.storage.signed_records(network).await?;
        let mut state = crate::state::StateSet::new();
        state.merge_all(network, records);
        Ok(state.agreed_range().or_else(|| {
            if self.inner.config.overlay_ipv4_auto {
                Some(crate::state::derived_ipv4_range(network))
            } else {
                self.inner.config.overlay_ipv4_range
            }
        }))
    }

    async fn range_conflicts(
        &self,
        network: NetworkId,
        range: Option<Ipv4Range>,
    ) -> Result<Vec<RangeConflict>> {
        let Some(range) = range else {
            return Ok(Vec::new());
        };
        let overlapping = self.inner.routes.overlapping_networks(network, range);
        let stored = self.inner.storage.list_networks().await?;
        Ok(overlapping
            .into_iter()
            .filter_map(|(id, range)| {
                let name = stored.iter().find(|n| n.network_id == id)?.name.clone();
                Some(RangeConflict {
                    network_id: id,
                    name,
                    range,
                })
            })
            .collect())
    }

    /// Starts requested networks in saved preference order, skipping overlaps.
    /// Called with the lifecycle lock held; skipped networks remain requested.
    async fn resume_networks_locked(&self) -> Result<()> {
        let order = self.inner.storage.network_start_order().await?;
        let mut stored = self.inner.storage.list_networks().await?;
        stored.sort_by_key(|n| {
            order
                .iter()
                .position(|id| *id == n.network_id)
                .unwrap_or(usize::MAX)
        });
        for network in stored {
            if !network.auto_start || self.is_active(network.network_id).await {
                continue;
            }
            let keys = NetworkKeys::derive(&network.name, &network.secret);
            match self.activate_with_keys_locked(keys).await {
                Ok(()) | Err(Error::NetworkRangeConflict { .. }) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    /// The overlay interface this agent owns, when it has one.
    ///
    /// One agent, one interface, so this is not asked per network: a packet
    /// on it may belong to any of them.
    pub fn overlay(&self) -> Option<OverlayStatus> {
        if !self.plugins().vpn {
            return None;
        }
        let interface = self.inner.interface.get()?;
        Some(OverlayStatus {
            interface: interface.name().to_string(),
            on_host: interface.on_host(),
            mtu: interface.mtu(),
            addresses: interface.wanted_addresses(),
            address_error: interface.address_error(),
            counters: interface.counters(),
            broadcast_rules: interface.broadcast_rules(),
        })
    }

    /// The hostname announced to peers.
    pub fn hostname(&self) -> String {
        self.inner.read_hostname()
    }

    /// Changes the name this agent answers to, and tells everyone.
    ///
    /// The name is reduced to a canonical form first, so what is stored is
    /// what every peer will compare against; the accepted form is returned.
    ///
    /// Every running network publishes a fresh signed claim, which is what
    /// gives up the previous name: there is one record per author, so a new
    /// version replaces the whole claim and no replica can keep the old name
    /// standing. A network that is not running picks it up when it starts.
    pub async fn set_hostname(&self, hostname: &str) -> Result<String> {
        let hostname = crate::state::sanitise_hostname(hostname);
        if hostname.is_empty() {
            return Err(Error::InvalidEncoding {
                kind: "hostname",
                reason: "must contain at least one letter, digit, `-`, `.` or `_`",
            });
        }

        // Stored first: if the process dies here, the next start uses the new
        // name rather than silently reverting to the old one.
        self.inner.storage.set_hostname(hostname.clone()).await?;
        self.inner.write_hostname(hostname.clone());

        let senders: Vec<mpsc::Sender<NetCommand>> = self
            .inner
            .networks
            .read()
            .await
            .values()
            .map(|handle| handle.commands.clone())
            .collect();
        for sender in senders {
            let _ = sender.send(NetCommand::SetHostname(hostname.clone())).await;
        }
        self.inner.roster_changed.send_replace(());
        Ok(hostname)
    }

    /// The underlying iroh endpoint, for callers that need more detail.
    pub fn endpoint(&self) -> &iroh::Endpoint {
        self.inner.adapter.endpoint()
    }

    /// Subscribes to agent events.
    ///
    /// The channel is bounded; a subscriber that falls behind is lagged rather
    /// than allowed to stall the runtime.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.inner.events.subscribe()
    }

    /// Subscribe to changes affecting the mesh DNS roster, exit offers or selected exit.
    /// Changes coalesce. Read the current status after subscribing and again on
    /// notification. Packet counters and routine control traffic do not wake subscribers.
    pub fn watch_roster(&self) -> watch::Receiver<()> {
        self.inner.roster_changed.subscribe()
    }

    /// Makes this agent a member of a network, activating it.
    ///
    /// The same `(name, secret)` always produces the same [`NetworkId`], on
    /// every device.
    ///
    /// An overlapping network stays configured and requested, but inactive;
    /// use [`Agent::switch_network`] to suspend the blockers explicitly.
    ///
    /// This is declarative and therefore **idempotent**: joining a network
    /// that is already active succeeds and changes nothing. That matters
    /// because a configured network is activated automatically at startup, so
    /// running the same command twice must not be an error. Use
    /// [`Agent::activate_network`] when you specifically want to know whether
    /// an inactive network was started.
    pub async fn join_network(
        &self,
        name: &NetworkName,
        secret: &NetworkSecret,
    ) -> Result<NetworkId> {
        self.join_network_with_broadcast(name, secret, None).await
    }

    /// Joins with an explicit broadcast choice; absent preserves saved policy.
    pub async fn join_network_with_broadcast(
        &self,
        name: &NetworkName,
        secret: &NetworkSecret,
        broadcast: Option<bool>,
    ) -> Result<NetworkId> {
        let _guard = self.inner.lifecycle.lock().await;
        let keys = NetworkKeys::derive(name, secret);
        let network_id = keys.network_id();

        // A network's identity is its name *and* its secret, so the same
        // name with a different secret is a different network — and one that
        // looks identical in anything that shows a name. Almost always a
        // mistyped secret, so it is said out loud rather than left to be
        // discovered as an empty network sitting beside a working one.
        if let Ok(configured) = self.inner.storage.list_networks().await {
            for other in configured {
                if other.name == *name && other.network_id != network_id {
                    tracing::warn!(
                        "`{name}` is already configured with a different secret, as {}. \
                         Joining with this one adds a second network under the same name; \
                         they share nothing. Check the secret, or use \
                         `tsng network secret` \
                         to see which is which.",
                        other.network_id
                    );
                }
            }
        }

        self.inner
            .storage
            .upsert_network(network_id, name.clone(), secret.clone(), true)
            .await?;
        if let Some(enabled) = broadcast {
            self.set_broadcast_locked(network_id, enabled).await?;
        }
        match self.activate_with_keys_locked(keys).await {
            // Already a member of exactly this network space: nothing to do.
            Ok(())
            | Err(Error::NetworkAlreadyActive(_))
            | Err(Error::NetworkRangeConflict { .. }) => Ok(network_id),
            Err(err) => Err(err),
        }
    }

    /// Offers this agent as an exit node in a network, or stops, now and
    /// after restart. Off unless somebody turns it on.
    pub async fn set_exit_offer(&self, network_id: NetworkId, enabled: bool) -> Result<()> {
        let _guard = self.inner.lifecycle.lock().await;
        self.inner
            .storage
            .set_exit_node(network_id, enabled)
            .await?;
        if self.is_active(network_id).await {
            let (reply, receive) = oneshot::channel();
            self.command(network_id, NetCommand::SetExitOffer { enabled, reply })
                .await?;
            receive.await.map_err(|_| Error::Stopped)?;
        }
        Ok(())
    }

    /// Sends this device's internet traffic through a member of a network,
    /// or back the ordinary way with `None`.
    ///
    /// A device has one default route, so choosing in one network clears the
    /// choice in the others. The member has to be connected and offering
    /// to be an exit node. Remembered across restarts.
    pub async fn set_exit_via(&self, network_id: NetworkId, via: Option<EndpointId>) -> Result<()> {
        let lifecycle = self.inner.lifecycle.clone().lock_owned().await;
        if !self.is_active(network_id).await {
            if via.is_some() {
                return Err(Error::NetworkNotActive(network_id));
            }
            return self.inner.storage.set_exit_via(network_id, None).await;
        }

        // The actor owns the guard through validation, persistence and routing,
        // even if the requesting IPC client disconnects halfway through.
        let (reply, receive) = oneshot::channel();
        self.command(
            network_id,
            NetCommand::SetExitVia {
                via,
                lifecycle,
                reply,
            },
        )
        .await?;
        receive.await.map_err(|_| Error::Stopped)?
    }

    /// Changes a network's local broadcast policy now and after restart.
    pub async fn set_broadcast(&self, network_id: NetworkId, enabled: bool) -> Result<()> {
        let _guard = self.inner.lifecycle.lock().await;
        self.set_broadcast_locked(network_id, enabled).await
    }

    async fn set_broadcast_locked(&self, network_id: NetworkId, enabled: bool) -> Result<()> {
        self.inner
            .storage
            .set_broadcast(network_id, enabled)
            .await?;
        if self.is_active(network_id).await {
            let (reply, receive) = oneshot::channel();
            self.command(network_id, NetCommand::SetBroadcast { enabled, reply })
                .await?;
            receive.await.map_err(|_| Error::Stopped)?;
        }
        Ok(())
    }

    /// Activates a configured network that is currently inactive.
    ///
    /// Fails with [`Error::NetworkAlreadyActive`] if it is already running.
    /// [`Agent::join_network`] is the forgiving version.
    pub async fn activate_network(&self, network_id: NetworkId) -> Result<()> {
        let _guard = self.inner.lifecycle.lock().await;
        let stored = self
            .inner
            .storage
            .list_networks()
            .await?
            .into_iter()
            .find(|stored| stored.network_id == network_id)
            .ok_or(Error::NetworkUnknown(network_id))?;
        let keys = NetworkKeys::derive(&stored.name, &stored.secret);
        self.inner.storage.set_auto_start(network_id, true).await?;
        self.activate_with_keys_locked(keys).await
    }

    /// Switches to a configured network, suspending every overlapping network.
    /// Suspended networks retain their auto-start request and resume when free.
    /// Returns the networks suspended by this request.
    pub async fn switch_network(&self, network_id: NetworkId) -> Result<Vec<NetworkId>> {
        let _guard = self.inner.lifecycle.lock().await;
        if self.inner.shutdown.is_triggered() {
            return Err(Error::Stopped);
        }
        let stored = self
            .inner
            .storage
            .list_networks()
            .await?
            .into_iter()
            .find(|n| n.network_id == network_id)
            .ok_or(Error::NetworkUnknown(network_id))?;
        let range = self.desired_range(network_id).await?;
        let conflicts = self.range_conflicts(network_id, range).await?;
        self.inner.storage.prefer_network(network_id).await?;
        let mut stopped = Vec::new();
        for conflict in conflicts {
            self.stop_network_locked(conflict.network_id).await?;
            stopped.push(conflict.network_id);
        }
        if !self.is_active(network_id).await {
            self.activate_with_keys_locked(NetworkKeys::derive(&stored.name, &stored.secret))
                .await?;
        }
        self.resume_networks_locked().await?;
        Ok(stopped)
    }

    async fn activate_with_keys_locked(&self, keys: NetworkKeys) -> Result<()> {
        if self.inner.shutdown.is_triggered() {
            return Err(Error::Stopped);
        }
        let network_id = keys.network_id();
        let mut networks = self.inner.networks.write().await;
        if networks.contains_key(&network_id) {
            return Err(Error::NetworkAlreadyActive(network_id));
        }
        let profile = crate::identity::ProfileBinding::sign(
            &self.inner.storage.active_profile_key().await?,
            network_id,
            self.endpoint_id(),
        );
        let stored = self
            .inner
            .storage
            .list_networks()
            .await?
            .into_iter()
            .find(|stored| stored.network_id == network_id);
        // Mandatory cleanup proofs must never be silently dropped on startup.
        let retirements = self
            .inner
            .storage
            .retirements(network_id, self.inner.limits.max_retirements)
            .await?;
        let vip_entries = self
            .inner
            .storage
            .vip_fields(
                network_id,
                self.inner
                    .limits
                    .max_vips
                    .saturating_mul(self.inner.limits.max_vip_fields)
                    .saturating_add(self.inner.limits.max_vip_tombstones),
            )
            .await?;
        let mut vips = crate::vip::VipSet::default();
        for id in vip_entries
            .iter()
            .map(|e| e.vip.clone())
            .collect::<std::collections::BTreeSet<_>>()
        {
            vips.merge(
                network_id,
                vip_entries
                    .iter()
                    .filter(|e| e.vip == id)
                    .cloned()
                    .collect(),
                &self.inner.limits,
            )?;
        }
        let vpn = self.plugins().vpn;
        let routes = if vpn {
            self.inner.routes.clone()
        } else {
            Arc::new(crate::overlay::RoutingTable::new())
        };
        let range = self.desired_range(network_id).await?;
        let exit = crate::overlay::ExitPolicy {
            offer: stored.as_ref().is_some_and(|s| s.exit_node),
            via: stored
                .as_ref()
                .and_then(|s| s.exit_via)
                .and_then(|bytes| EndpointId::from_bytes(&bytes).ok()),
        };
        if let Some(range) = range {
            let conflicts = routes.overlapping_networks(network_id, range);
            if !conflicts.is_empty() {
                return Err(Error::NetworkRangeConflict {
                    network: network_id,
                    range,
                    conflicts: conflicts.into_iter().map(|(id, _)| id).collect(),
                });
            }
        }
        routes
            .set_network(
                network_id,
                crate::overlay::NetworkRoutes {
                    range,
                    exit,
                    ..Default::default()
                },
            )
            .map_err(|err| Error::Rejected {
                reason: err.to_string(),
            })?;
        let mut backends: Vec<Arc<dyn crate::discovery::NetworkDiscovery>> =
            vec![group::discovery(self)];
        if let Some(discovery) = &self.inner.config.discovery {
            backends.push(discovery.clone());
        }
        if let Some(dht) = &self.inner.config.dht {
            backends.push(dht.for_network(&keys));
        }
        let discovery = Some(
            Arc::new(crate::discovery::CompositeDiscovery::new(backends))
                as Arc<dyn crate::discovery::NetworkDiscovery>,
        );

        let broadcast = stored.as_ref().is_none_or(|stored| stored.broadcast);
        let protocols =
            self.effective_protocols(stored.as_ref().and_then(|s| s.protocols.as_ref()));
        let plugins = self.selected_carriers(&protocols);
        if !plugins.is_empty() {
            self.inner.ensure_interface().await;
        }
        let handle = network::spawn(RuntimeParams {
            profile,
            agent: Arc::downgrade(&self.inner),
            vips,
            retirements,
            broadcast,
            keys,
            adapter: self.inner.adapter.clone(),
            storage: self.inner.storage.clone(),
            events: self.inner.events.clone(),
            limits: Arc::clone(&self.inner.limits),
            reconnect: self.inner.config.reconnect.clone(),
            discovery,
            discovery_interval: self.inner.config.discovery_interval,
            discovery_policy: self.inner.config.discovery_policy.clone(),
            available_carriers: self.inner.config.carriers.clone(),
            tunnel: self.inner.config.tunnel.clone().filter(|_| vpn),
            carriers: plugins.clone(),
            routes,
            interface: self.inner.interface.get().cloned().filter(|_| vpn),
            hostname: self.inner.read_hostname(),
            transport: self.inner.transport.get().cloned(),
            device_secret: self.inner.identity.signing_key(),
            #[cfg(feature = "testing")]
            unreachable_data_peers: Arc::clone(&self.inner.config.unreachable_data_peers),
            ipv4_range: range,
            range_changed: self.inner.range_changed.clone(),
            roster_changed: self.inner.roster_changed.clone(),
        });
        networks.insert(network_id, handle);
        drop(networks);

        for plugin in &plugins {
            plugin.on_network_activated(network_id);
        }
        if vpn && let Some(tunnel) = &self.inner.config.tunnel {
            tunnel.on_network_activated(network_id);
        }

        self.inner.roster_changed.send_replace(());
        let _ = self.inner.events.send(Event::NetworkActivated {
            network: network_id,
        });
        Ok(())
    }

    /// Deactivates a running network, leaving its configuration in place.
    ///
    /// This is a local action. It is not a signed revocation of membership and
    /// it does not remove this agent from anyone else's view of the network.
    /// Other networks keep running.
    pub async fn deactivate_network(&self, network_id: NetworkId) -> Result<()> {
        let _guard = self.inner.lifecycle.lock().await;
        if !self.is_active(network_id).await {
            return Err(Error::NetworkNotActive(network_id));
        }
        self.inner.storage.set_auto_start(network_id, false).await?;
        self.stop_network_locked(network_id).await?;
        self.resume_networks_locked().await
    }

    /// Stops a configured network, including one already suspended by overlap.
    /// Clears its auto-start request so it will not resume behind the user.
    pub async fn pause_network(&self, network_id: NetworkId) -> Result<()> {
        let _guard = self.inner.lifecycle.lock().await;
        if self.inner.shutdown.is_triggered() {
            return Err(Error::Stopped);
        }
        self.inner.storage.set_auto_start(network_id, false).await?;
        if self.is_active(network_id).await {
            self.stop_network_locked(network_id).await?;
        }
        self.resume_networks_locked().await
    }

    async fn stop_network_locked(&self, network_id: NetworkId) -> Result<()> {
        self.inner.speed.remove_network(network_id);
        let handle = {
            let mut networks = self.inner.networks.write().await;
            networks
                .remove(&network_id)
                .ok_or(Error::NetworkNotActive(network_id))?
        };
        handle.stop().await;
        for plugin in &self.inner.config.carriers {
            plugin.on_network_deactivated(network_id);
        }
        if let Some(tunnel) = &self.inner.config.tunnel {
            tunnel.on_network_deactivated(network_id);
        }
        // The network's addresses come off the interface; the interface
        // itself stays, because the agent owns it and other networks may
        // still be using it.
        self.inner.routes.remove_network(network_id);
        if let Some(interface) = self.inner.interface.get() {
            interface
                .set_underlay(network_id, Vec::new(), Vec::new())
                .await;
        }
        if let Some(interface) = self.inner.interface.get()
            && let Err(err) = interface.sync_addresses().await
        {
            tracing::warn!(%err, "cannot update the overlay addresses");
        }
        if let Some(interface) = self.inner.interface.get() {
            interface.sync_broadcast_rules().await;
            interface.sync_exit_rules().await;
        }
        self.inner.roster_changed.send_replace(());
        Ok(())
    }

    /// Deactivates a network if it is running and removes it from the state
    /// store together with its cached hints.
    ///
    /// Local and silent: nobody is told. [`Agent::leave_network`] is the one
    /// that says goodbye first, and is what a person means by leaving.
    pub async fn forget_network(&self, network_id: NetworkId) -> Result<()> {
        let _guard = self.inner.lifecycle.lock().await;
        self.forget_network_locked(network_id).await
    }

    async fn forget_network_locked(&self, network_id: NetworkId) -> Result<()> {
        if self.is_active(network_id).await {
            self.stop_network_locked(network_id).await?;
        }
        self.inner.storage.remove_network(network_id).await?;
        self.inner.roster_changed.send_replace(());
        for plugin in &self.inner.config.carriers {
            plugin.on_network_forgotten(network_id);
        }
        if let Some(tunnel) = &self.inner.config.tunnel {
            tunnel.on_network_forgotten(network_id).await;
        }
        self.resume_networks_locked().await
    }

    /// Leaves a network: gives up what was claimed, then forgets it.
    ///
    /// The order matters and cannot be improved on. A signed `Release` goes
    /// out first, while there are still sessions to carry it, so the address
    /// and name this agent held are freed for somebody else rather than
    /// staying reserved to a member that has gone. Only then is the network
    /// deactivated and removed.
    ///
    /// Reaching every member is not on offer and never could be: a member
    /// that is away hears the tombstone from the ones that were here, the
    /// same way it hears everything else. Leaving with nobody connected
    /// tells nobody, and says so in the outcome rather than pretending.
    ///
    /// The author's version counter is deliberately **kept**. Rejoining the
    /// same network with the same device key must continue from a higher
    /// version than the release, or every replica would treat the new claim
    /// as stale and ignore it.
    pub async fn leave_network(&self, network_id: NetworkId) -> Result<LeaveOutcome> {
        let _guard = self.inner.lifecycle.lock().await;
        let mut outcome = LeaveOutcome::default();
        if self.is_active(network_id).await {
            let (reply_tx, reply_rx) = oneshot::channel();
            self.command(network_id, NetCommand::Release { reply: reply_tx })
                .await?;
            if let Ok(peers) = reply_rx.await {
                outcome.announced = true;
                outcome.peers_told = peers;
            }
            // The tombstone is queued on each session, not yet written to
            // the wire. A short pause is the difference between peers
            // hearing it now and hearing it from somebody else much later.
            if outcome.peers_told > 0 {
                tokio::time::sleep(RELEASE_FLUSH).await;
            }
        }
        self.forget_network_locked(network_id).await?;
        Ok(outcome)
    }

    /// Whether a network is currently running.
    pub async fn is_active(&self, network_id: NetworkId) -> bool {
        self.inner.networks.read().await.contains_key(&network_id)
    }

    /// Retrieve the locally stored secret for an explicit user export.
    /// Status and ordinary network listings never include it.
    pub async fn network_secret(&self, network_id: NetworkId) -> Result<NetworkSecret> {
        self.inner
            .storage
            .list_networks()
            .await?
            .into_iter()
            .find(|network| network.network_id == network_id)
            .map(|network| network.secret)
            .ok_or(Error::NetworkUnknown(network_id))
    }

    /// Lists configured networks and whether each is running.
    pub async fn list_networks(&self) -> Result<Vec<ConfiguredNetwork>> {
        let active: Vec<NetworkId> = self.inner.networks.read().await.keys().copied().collect();
        Ok(self
            .inner
            .storage
            .list_networks()
            .await?
            .into_iter()
            .map(|stored| ConfiguredNetwork {
                protocols: self.effective_protocols(stored.protocols.as_ref()),
                broadcast: stored.broadcast,
                network_id: stored.network_id,
                name: stored.name,
                auto_start: stored.auto_start,
                active: active.contains(&stored.network_id),
            })
            .collect())
    }

    /// Sends a control message to one authenticated peer in one network.
    ///
    /// Fails if that network is not active or if there is no authenticated
    /// session with that peer *in that network*. Being authenticated in network
    /// A never grants the right to send into network B.
    pub async fn send(
        &self,
        network_id: NetworkId,
        peer: EndpointId,
        message: ControlMessage,
    ) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.command(
            network_id,
            NetCommand::Send {
                peer,
                message,
                reply: reply_tx,
            },
        )
        .await?;
        reply_rx.await.map_err(|_| Error::Stopped)?
    }

    /// Sends a control message to every authenticated peer in a network.
    ///
    /// Returns how many sessions accepted it into their outbound queue.
    pub async fn broadcast(&self, network_id: NetworkId, message: ControlMessage) -> Result<usize> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.command(
            network_id,
            NetCommand::Broadcast {
                message,
                reply: reply_tx,
            },
        )
        .await?;
        reply_rx.await.map_err(|_| Error::Stopped)
    }

    /// Status of one running network.
    pub async fn network_status(&self, network_id: NetworkId) -> Result<NetworkStatus> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.command(network_id, NetCommand::Status { reply: reply_tx })
            .await?;
        reply_rx
            .await
            .map(|boxed| *boxed)
            .map_err(|_| Error::Stopped)
    }

    /// Status of the whole agent, including configured but inactive networks.
    pub async fn status(&self) -> Result<AgentStatus> {
        let endpoint = self.inner.adapter.snapshot();
        let active: Vec<NetworkId> = self.inner.networks.read().await.keys().copied().collect();

        let mut networks = Vec::new();
        for stored in self.inner.storage.list_networks().await? {
            if active.contains(&stored.network_id)
                && let Ok(mut status) = self.network_status(stored.network_id).await
            {
                status.auto_start = stored.auto_start;
                networks.push(status);
                continue;
            }
            let keys = NetworkKeys::derive(&stored.name, &stored.secret);
            let range = self.desired_range(stored.network_id).await?;
            let range_conflicts = self.range_conflicts(stored.network_id, range).await?;
            let fields = self
                .inner
                .storage
                .vip_fields(
                    stored.network_id,
                    self.inner
                        .limits
                        .max_vips
                        .saturating_mul(self.inner.limits.max_vip_fields)
                        .saturating_add(self.inner.limits.max_vip_tombstones),
                )
                .await?;
            let mut service_state = crate::vip::VipSet::default();
            for id in fields
                .iter()
                .map(|e| e.vip.clone())
                .collect::<std::collections::BTreeSet<_>>()
            {
                service_state.merge(
                    stored.network_id,
                    fields.iter().filter(|e| e.vip == id).cloned().collect(),
                    &self.inner.limits,
                )?;
            }
            let vips = service_state
                .configs()
                .into_iter()
                .map(|config| crate::vip::VipStatus {
                    revision: service_state.revision(&config.id),
                    config,
                    address: None,
                    error: Some("network is inactive".into()),
                    listeners: vec![],
                })
                .collect();
            networks.push(NetworkStatus {
                speed: Default::default(),
                vips,
                protocols: self.effective_protocols(stored.protocols.as_ref()),
                auto_start: stored.auto_start,
                broadcast: stored.broadcast,
                exit_offer: stored.exit_node,
                exit_via: stored
                    .exit_via
                    .and_then(|bytes| EndpointId::from_bytes(&bytes).ok()),
                exit_via_online: false,
                exit_traffic: None,
                exit_rules: Default::default(),
                descriptor: keys.descriptor(),
                name: stored.name,
                network_id: stored.network_id,
                state: NetworkState::Inactive,
                peers: Vec::new(),
                candidates: Vec::new(),
                // The range is available from signed state or the deterministic
                // default even while the network has no runtime.
                members: Vec::new(),
                hostname_conflict: None,
                range,
                range_conflict: range_conflicts.first().map(|conflict| conflict.range),
                range_conflicts,
                metrics: NetworkMetrics::default(),
                relay: Default::default(),
            });
        }

        Ok(AgentStatus {
            endpoint_id: endpoint.endpoint_id,
            hostname: self.inner.read_hostname(),
            bound_sockets: endpoint.bound_sockets,
            observed_addrs: endpoint.observed_addrs,
            endpoint_addr: self.inner.adapter.addr(),
            cache_outcome: self.inner.storage.cache_outcome().clone(),
            cache_healthy: self.inner.storage.cache_healthy(),
            networks,
        })
    }

    /// Resends this agent's announcement to every peer of a network.
    ///
    /// Plugins normally trigger this themselves through
    /// [`crate::dataplane::PluginContext::request_reannounce`] when their
    /// capability changes.
    pub async fn reannounce(&self, network_id: NetworkId) -> Result<()> {
        self.command(network_id, NetCommand::Reannounce).await
    }

    /// Asks one network to re-evaluate known peers and dials right now.
    /// External lookup still follows its connected/isolation policy.
    ///
    /// Call this when the host's network environment changed. Platform wake-up
    /// notifications can be wired to it later.
    pub async fn recheck_network(&self, network_id: NetworkId) -> Result<()> {
        self.command(network_id, NetCommand::Recheck).await
    }

    /// Asks every running network to re-evaluate known peers right now.
    pub async fn recheck(&self) {
        let senders: Vec<mpsc::Sender<NetCommand>> = self
            .inner
            .networks
            .read()
            .await
            .values()
            .map(|handle| handle.commands.clone())
            .collect();
        for sender in senders {
            let _ = sender.send(NetCommand::Recheck).await;
        }
    }

    /// Stops every network, the accept loop and the endpoint.
    ///
    /// After this returns, the state directory can be opened by another agent.
    pub async fn shutdown(&self) {
        self.inner.shutdown.trigger();
        self.inner.speed.shutdown();
        let lifecycle_guard = self.inner.lifecycle.lock().await;

        let handles: Vec<NetworkHandle> = {
            let mut networks = self.inner.networks.write().await;
            networks.drain().map(|(_, handle)| handle).collect()
        };
        for handle in handles {
            handle.stop().await;
        }

        drop(lifecycle_guard);
        if let Some(dht) = &self.inner.config.dht {
            dht.shutdown().await;
        }

        // iroh's own close waits for peers to acknowledge; a peer that has
        // gone silent must not decide how long that takes.
        if tokio::time::timeout(TASK_GRACE, self.inner.adapter.close())
            .await
            .is_err()
        {
            tracing::warn!("the endpoint did not close in time; abandoning it");
        }

        for (what, handle) in [
            ("inbound connections", &self.inner.accept_task),
            ("plugin requests", &self.inner.plugin_task),
            ("range conflicts", &self.inner.range_task),
        ] {
            let task = handle.lock().ok().and_then(|mut guard| guard.take());
            if let Some(task) = task {
                wind_down(task, TASK_GRACE, what).await;
            }
        }

        // The interface goes with the agent that owns it. Before the
        // plugins, so nothing is still trying to write to it.
        if let Some(interface) = self.inner.interface.get() {
            interface.remove().await;
        }

        // Plugins remove whatever system objects they created. A plugin that
        // misbehaves here must not hold up the agent, so this is bounded.
        for plugin in &self.inner.config.carriers {
            if tokio::time::timeout(PLUGIN_SHUTDOWN_GRACE, plugin.shutdown())
                .await
                .is_err()
            {
                tracing::warn!(
                    protocol = plugin.protocol_id(),
                    "plugin did not shut down in time"
                );
            }
        }

        if let Some(tunnel) = &self.inner.config.tunnel
            && tokio::time::timeout(PLUGIN_SHUTDOWN_GRACE, tunnel.shutdown())
                .await
                .is_err()
        {
            tracing::warn!("data encryption engine did not shut down in time");
        }

        // Release the directory so another instance can claim it right away.
        self.inner.storage.close().await;
    }

    async fn command(&self, network_id: NetworkId, command: NetCommand) -> Result<()> {
        let sender = {
            let networks = self.inner.networks.read().await;
            networks
                .get(&network_id)
                .map(|handle| handle.commands.clone())
                .ok_or(Error::NetworkNotActive(network_id))?
        };
        sender.send(command).await.map_err(|_| Error::Stopped)
    }
}

/// Processes coalesced conflict notifications without blocking a network actor.
async fn range_conflict_loop(inner: Weak<Inner>, mut updates: watch::Receiver<()>) {
    loop {
        let Some(owner) = inner.upgrade() else {
            return;
        };
        let shutdown = owner.shutdown.clone();
        drop(owner);
        tokio::select! {
            _ = shutdown.wait() => return,
            result = updates.changed() => if result.is_err() { return; },
        }
        let Some(inner) = inner.upgrade() else {
            return;
        };
        let agent = Agent { inner };
        let _guard = agent.inner.lifecycle.lock().await;
        if agent.inner.shutdown.is_triggered() {
            return;
        }
        let blocked: Vec<_> = agent
            .inner
            .networks
            .read()
            .await
            .iter()
            .filter(|(_, h)| h.range_blocked.load(std::sync::atomic::Ordering::Acquire))
            .map(|(id, _)| *id)
            .collect();
        for id in blocked {
            if let Err(err) = agent.stop_network_locked(id).await {
                tracing::warn!(%err, "cannot suspend overlapping network");
            }
        }
        if let Err(err) = agent.resume_networks_locked().await {
            tracing::warn!(%err, "cannot resume suspended networks");
        }
    }
}

/// How long a release is given to reach the sessions it was queued on.
///
/// Short: it is one small message on a connection that is already open, and
/// the alternative to waiting at all is tearing the sessions down underneath
/// it.
const RELEASE_FLUSH: std::time::Duration = std::time::Duration::from_millis(300);

/// What happened when an agent left a network.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LeaveOutcome {
    /// Whether a signed release was published at all.
    ///
    /// `false` when the network was not running: there was nothing to
    /// publish it from, so this was a local removal only.
    pub announced: bool,
    /// How many connected peers it was sent to.
    ///
    /// Zero with `announced` true means the tombstone is in this agent's
    /// own state and nowhere else, and it is leaving with it — so nobody
    /// will learn of it.
    pub peers_told: usize,
}

/// How long each plugin gets to tear itself down during agent shutdown.
const PLUGIN_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// Serves requests plugins make of the agent.
///
/// Holds only a weak reference, so it exits once the agent is dropped.
async fn plugin_request_loop(weak: Weak<Inner>, mut requests: mpsc::Receiver<PluginRequest>) {
    let Some(inner) = weak.upgrade() else {
        return;
    };
    let shutdown = inner.shutdown.clone();
    drop(inner);

    loop {
        let request = tokio::select! {
            biased;
            _ = shutdown.wait() => break,
            request = requests.recv() => match request {
                Some(request) => request,
                None => break,
            },
        };

        let Some(inner) = weak.upgrade() else {
            break;
        };

        match request {
            PluginRequest::Reannounce(network) => {
                let sender = {
                    let networks = inner.networks.read().await;
                    networks.get(&network).map(|handle| handle.commands.clone())
                };
                // A plugin asking about a network that is no longer active is
                // normal, not an error.
                if let Some(sender) = sender {
                    let _ = sender.send(NetCommand::Reannounce).await;
                }
            }
            PluginRequest::Error {
                network,
                protocol,
                reason,
            } => {
                let sender = {
                    let networks = inner.networks.read().await;
                    networks.get(&network).map(|handle| handle.commands.clone())
                };
                match sender {
                    // The runtime owns this network's counters, so the error
                    // is counted and published in one place.
                    Some(sender) => {
                        let _ = sender
                            .send(NetCommand::PluginError { protocol, reason })
                            .await;
                    }
                    // The network is gone; there is nothing to count it
                    // against, but the report is still worth publishing.
                    None => {
                        let _ = inner.events.send(Event::PluginError {
                            network,
                            protocol,
                            reason,
                        });
                    }
                }
            }
            PluginRequest::ProtocolFailure {
                network,
                peer,
                protocol,
                reason,
            } => {
                let sender = {
                    let networks = inner.networks.read().await;
                    networks.get(&network).map(|handle| handle.commands.clone())
                };
                if let Some(sender) = sender {
                    let _ = sender
                        .send(NetCommand::ProtocolFailure {
                            peer,
                            protocol,
                            reason,
                        })
                        .await;
                }
            }
        }
    }
}

/// Accepts inbound connections and routes authenticated sessions to networks.
///
/// Holds only a weak reference, so dropping every [`Agent`] handle lets the
/// runtime state be released and this loop exit.
async fn accept_loop(weak: Weak<Inner>) {
    let Some(inner) = weak.upgrade() else {
        return;
    };
    let endpoint = inner.adapter.endpoint().clone();
    let shutdown = inner.shutdown.clone();
    let permits = Arc::new(tokio::sync::Semaphore::new(
        inner.limits.max_inbound_handshakes,
    ));
    drop(inner);

    loop {
        let incoming = tokio::select! {
            biased;
            _ = shutdown.wait() => break,
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => incoming,
                None => break,
            },
        };

        let Some(inner) = weak.upgrade() else {
            break;
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            // Too many handshakes in flight: refuse cheaply instead of queueing.
            incoming.refuse();
            continue;
        };

        tokio::spawn(async move {
            let _permit = permit;
            handle_incoming(inner, incoming).await;
        });
    }
}

async fn handle_incoming(inner: Arc<Inner>, incoming: iroh::endpoint::Incoming) {
    let connecting = match incoming.accept() {
        Ok(connecting) => connecting,
        Err(err) => {
            tracing::debug!(%err, "inbound connection could not be accepted");
            return;
        }
    };
    let conn = match connecting.await {
        Ok(conn) => conn,
        Err(err) => {
            tracing::debug!(%err, "inbound connection failed during setup");
            return;
        }
    };
    let peer = conn.remote_id();
    if conn.alpn() == group::SERVICE_ALPN {
        group::accept_service(&inner, conn);
        return;
    }
    if conn.alpn() == crate::ai::PRIVATE_ALPN {
        group::accept_private(&inner, conn);
        return;
    }
    if conn.alpn() == group::ALPN || conn.alpn() == group::INVITATION_ALPN {
        group::accept(&inner, conn);
        return;
    }

    // Two protocols share the endpoint; they are told apart here and never mix.
    if conn.alpn() == crate::proto::message::DATA_ALPN {
        handle_inbound_data(inner, conn).await;
        return;
    }

    if conn.alpn() == crate::ai::ALPN {
        if let Ok(permit) = inner.ai_permits.clone().try_acquire_owned() {
            tokio::spawn(async move {
                let _permit = permit;
                let _ = ai::serve(&inner, conn, None).await;
            });
        }
        return;
    }
    let (mut send, mut recv) = match conn.accept_bi().await {
        Ok(streams) => streams,
        Err(err) => {
            tracing::debug!(%err, "peer did not open a control stream");
            return;
        }
    };

    // Snapshot the active networks so the handshake's lookup stays synchronous.
    let known: HashMap<NetworkId, NetworkKeys> = inner
        .networks
        .read()
        .await
        .iter()
        .map(|(id, handle)| (*id, handle.keys.clone()))
        .collect();

    let local_id = inner.identity.endpoint_id();
    let outcome = handshake::respond(
        &conn,
        &mut send,
        &mut recv,
        local_id,
        &inner.limits,
        |network_id| known.get(&network_id).cloned(),
    )
    .await;

    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(err) => {
            // The network id is deliberately not reported here: before a
            // successful handshake the peer's claim is unverified.
            let network = None;
            conn.close(2u32.into(), b"handshake rejected");
            let _ = inner.events.send(Event::HandshakeRejected {
                network,
                peer: Some(peer),
                reason: err.to_string(),
            });
            return;
        }
    };

    let sender = {
        let networks = inner.networks.read().await;
        networks
            .get(&outcome.network_id)
            .map(|handle| handle.commands.clone())
    };
    let Some(sender) = sender else {
        // The network was deactivated while the handshake ran.
        conn.close(3u32.into(), b"network no longer active");
        return;
    };

    let inbound = InboundSession {
        conn,
        send,
        recv,
        outcome,
    };
    if sender
        .send(NetCommand::Inbound(Box::new(inbound)))
        .await
        .is_err()
    {
        tracing::debug!("network runtime stopped before the session could be installed");
    }
}

/// Completes an inbound data plane connection and routes it to its network.
async fn handle_inbound_data(inner: Arc<Inner>, conn: iroh::endpoint::Connection) {
    let Some(transport) = inner.transport.get().cloned() else {
        conn.close(5u32.into(), b"data plane not ready");
        return;
    };
    let iroh_transport =
        if let Some(iroh) = transport.as_ref().as_any().downcast_ref::<IrohTransport>() {
            Some(iroh)
        } else if let Some(multi) = transport
            .as_ref()
            .as_any()
            .downcast_ref::<crate::dataplane::MultiPacketTransport>()
        {
            multi
                .default_transport()
                .as_ref()
                .as_any()
                .downcast_ref::<IrohTransport>()
        } else {
            None
        };
    let Some(iroh_transport) = iroh_transport else {
        conn.close(5u32.into(), b"unsupported data transport");
        return;
    };

    let inbound = match iroh_transport.accept(conn).await {
        Ok(inbound) => inbound,
        Err(err) => {
            tracing::debug!(%err, "inbound data channel rejected");
            return;
        }
    };

    let sender = {
        let networks = inner.networks.read().await;
        networks
            .get(&inbound.network)
            .map(|handle| handle.commands.clone())
    };
    let Some(sender) = sender else {
        // The network went away while the channel was being set up.
        return;
    };
    if sender
        .send(NetCommand::InboundLink(Box::new(inbound)))
        .await
        .is_err()
    {
        tracing::debug!("network runtime stopped before the data link was installed");
    }
}

/// Picks the hostname to announce.
///
/// Order: an explicit choice, then one the user set earlier and the store
/// kept, then the machine's own name, then a fallback derived from the
/// endpoint id for the rare host that has no usable name.
///
/// No shell is involved at any step: the system name comes from the platform
/// call, not from running `hostname`.
fn resolve_hostname(
    config: &AgentConfig,
    storage: &Storage,
    endpoint_id: EndpointId,
) -> Result<String> {
    if let Some(hostname) = &config.hostname {
        return Ok(crate::state::sanitise_hostname(hostname));
    }
    if let Some(stored) = storage.hostname_blocking()?
        && !stored.is_empty()
    {
        return Ok(crate::state::sanitise_hostname(&stored));
    }
    if let Some(system) = system_hostname() {
        return Ok(system);
    }
    Ok(format!("tsunagi-{}", endpoint_id.fmt_short()))
}

/// The machine's own name, if it has a usable one.
///
/// Some hosts answer with `localhost`, or with nothing at all. That is not a
/// name that distinguishes this device from any other, so it is treated as
/// absent and the caller falls back to something that does.
pub fn system_hostname() -> Option<String> {
    let raw = gethostname::gethostname();
    let name = crate::state::sanitise_hostname(&raw.to_string_lossy());
    if name.is_empty() || name.eq_ignore_ascii_case("localhost") {
        return None;
    }
    Some(name)
}
