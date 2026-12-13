//! The boundary to the operating system's packet interface.
//!
//! One agent has one of these, and it belongs to the agent rather than to
//! any protocol: a packet arriving here is routed to whichever peer owns its
//! destination, over whichever protocol has a link to that peer.
//!
//! Two implementations:
//!
//! * [`MemoryTun`] keeps packets in memory. It needs no privileges at all and
//!   is what the test suite uses, so the entire data plane — handshake,
//!   encryption, routing — is exercised without touching the host.
//! * `SystemTun`, behind the `tun-device` feature, is a real TUN interface.
//!   Creating one needs `CAP_NET_ADMIN`, and it is
//!   [`provision`](super::provision) that holds that and creates it.

use std::sync::Arc;

use bytes::Bytes;

use crate::BoxFuture;
use crate::overlay::OverlayError;

/// What a device should look like once created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunRequest {
    /// Interface name to ask for.
    pub name: String,
    /// Every overlay address this host answers to, and no others.
    ///
    /// One per network the agent is in — one agent has one interface, and
    /// it carries them all. A list rather than one address because
    /// carrying only the first is carrying only the first network: the
    /// others have addresses the operating system has never heard of, and
    /// their traffic goes nowhere.
    ///
    /// Allocated and signed at the system level, never derived from a
    /// protocol's key: every protocol carries traffic for the same
    /// addresses.
    pub addresses: Vec<super::Cidr>,
    /// Interface MTU.
    pub mtu: u32,
}

impl TunRequest {
    /// A request carrying nothing but a name and an MTU.
    ///
    /// Used where the addresses have already been applied to the host, so the
    /// device itself only needs opening.
    pub fn bare(name: impl Into<String>, mtu: u32) -> Self {
        Self {
            name: name.into(),
            addresses: Vec::new(),
            mtu,
        }
    }
}

/// A packet interface.
///
/// `recv` yields packets the operating system wants sent; `send` delivers
/// packets that arrived from a peer.
pub trait TunDevice: Send + Sync + std::fmt::Debug + 'static {
    /// The interface name the operating system actually gave us.
    fn name(&self) -> &str;

    /// The interface MTU.
    fn mtu(&self) -> u32;

    /// Supply the local Wintun address and exit selection used for off-mesh flows.
    #[cfg(any(windows, test))]
    fn set_exit_source(&self, _addresses: &[super::Cidr], _source: Option<std::net::Ipv4Addr>) {}

    /// The next packet the operating system wants to send, or `None` once the
    /// device is gone.
    fn recv(&self) -> BoxFuture<'_, Option<Bytes>>;

    /// Delivers a packet to the operating system.
    fn send<'a>(&'a self, packet: Bytes) -> BoxFuture<'a, Result<(), OverlayError>>;
}

/// Creates packet interfaces.
pub trait TunFactory: Send + Sync + std::fmt::Debug + 'static {
    /// A short name used in diagnostics.
    fn name(&self) -> &str;

    /// Whether what this factory creates exists on the host.
    ///
    /// `false` for an in-memory device: it has a name and an MTU and nothing
    /// else — no link, no addresses, nothing for the operating system to
    /// route through or to attach a resolver setting to. Stated rather than
    /// guessed from the name, because a name is not evidence: an in-memory
    /// `tsun0` and a real `tsun0` belonging to another agent look identical
    /// from here, and configuring the operating system for the first would
    /// land on the second.
    fn on_host(&self) -> bool;

    /// Bind a socket carrying a VIP health check to this overlay on platforms
    /// that explicitly route mesh transport sockets outside the VPN.
    fn bind_overlay_socket(
        &self,
        _socket: &tokio::net::TcpSocket,
        _source: std::net::Ipv4Addr,
    ) -> std::io::Result<()> {
        Ok(())
    }

    /// Assigned overlay addresses when the OS chooses a new interface name on reconfiguration.
    fn assigned_addresses(&self) -> Vec<std::net::IpAddr> {
        Vec::new()
    }

    /// Creates a device.
    fn create<'a>(
        &'a self,
        request: TunRequest,
    ) -> BoxFuture<'a, Result<Arc<dyn TunDevice>, OverlayError>>;

    /// Applies a changed request to an interface that already exists.
    ///
    /// The overlay IPv4 address is allocated at run time, so it can change
    /// while the agent runs. A factory that manages the host applies that to
    /// the live interface, without recreating it: recreating would drop every
    /// tunnel riding on it.
    ///
    /// The default does nothing, which is right for a factory that only
    /// attaches to an interface somebody else prepared.
    fn reconfigure<'a>(&'a self, _request: TunRequest) -> BoxFuture<'a, Result<(), OverlayError>> {
        Box::pin(async move { Ok(()) })
    }

    /// The host rules for this factory's interface, when it manages the host.
    ///
    /// `None` for an in-memory device or an interface somebody else prepared:
    /// there is nothing of ours to route or to open in a firewall.
    fn host_rules(&self) -> Option<Arc<dyn super::hostrules::BroadcastHostRules>> {
        None
    }

    /// Removes an interface this factory created.
    ///
    /// Runs on the teardown path, so it reports rather than fails: there is
    /// nothing useful to do about a failure at that point, and an interface
    /// that is already gone is the desired outcome anyway.
    fn destroy<'a>(&'a self, _name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {})
    }
}

/// An in-memory packet interface.
///
/// Nothing reaches the operating system. Packets the device "sends" can be
/// read back with [`MemoryTun::pop_to_os`], and packets can be injected as if
/// the operating system produced them with [`MemoryTun::push_from_os`].
#[derive(Debug)]
pub struct MemoryTun {
    name: String,
    mtu: u32,
    from_os_tx: tokio::sync::mpsc::UnboundedSender<Bytes>,
    from_os_rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Bytes>>,
    to_os_tx: tokio::sync::mpsc::UnboundedSender<Bytes>,
    to_os_rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Bytes>>,
    /// Set once the device is gone, so a reader stops rather than waiting
    /// for a packet that will never come.
    ///
    /// A `watch` rather than a `Notify`: closing must be seen by a reader
    /// that has not started waiting yet as well as by one already waiting —
    /// a device can be removed before the loop reading it has been polled
    /// even once. The receiver is kept for the same reason: a `watch` send
    /// with nobody subscribed does nothing at all.
    closed: tokio::sync::watch::Sender<bool>,
    closed_rx: tokio::sync::watch::Receiver<bool>,
}

impl MemoryTun {
    /// Creates a device with the given name and MTU.
    pub fn new(name: impl Into<String>, mtu: u32) -> Arc<Self> {
        let (from_os_tx, from_os_rx) = tokio::sync::mpsc::unbounded_channel();
        let (to_os_tx, to_os_rx) = tokio::sync::mpsc::unbounded_channel();
        let (closed, closed_rx) = tokio::sync::watch::channel(false);
        Arc::new(Self {
            name: name.into(),
            mtu,
            from_os_tx,
            from_os_rx: tokio::sync::Mutex::new(from_os_rx),
            to_os_tx,
            to_os_rx: tokio::sync::Mutex::new(to_os_rx),
            closed,
            closed_rx,
        })
    }

    /// Marks the device gone, so the packet loop reading it ends.
    ///
    /// A real interface reports end of stream when it is removed; this is
    /// how that happens here. Without it teardown waits out the whole grace
    /// period for a reader that had no way of knowing.
    pub fn close(&self) {
        let _ = self.closed.send(true);
    }

    /// Injects a packet as if the operating system had produced it.
    pub fn push_from_os(&self, packet: Bytes) {
        let _ = self.from_os_tx.send(packet);
    }

    /// Takes the next packet the device delivered to the operating system.
    pub async fn pop_to_os(&self) -> Option<Bytes> {
        self.to_os_rx.lock().await.recv().await
    }
}

impl TunDevice for MemoryTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> u32 {
        self.mtu
    }

    fn recv(&self) -> BoxFuture<'_, Option<Bytes>> {
        Box::pin(async move {
            let mut closed = self.closed_rx.clone();
            if *closed.borrow_and_update() {
                return None;
            }
            let mut queue = self.from_os_rx.lock().await;
            tokio::select! {
                packet = queue.recv() => packet,
                _ = closed.changed() => None,
            }
        })
    }

    fn send<'a>(&'a self, packet: Bytes) -> BoxFuture<'a, Result<(), OverlayError>> {
        Box::pin(async move {
            let _ = self.to_os_tx.send(packet);
            Ok(())
        })
    }
}

/// Whether an address is assigned to some interface on this host.
///
/// Binding a UDP socket to a specific address only succeeds when the address
/// is local, which makes this a cheap check that needs no privileges and no
/// platform-specific code. It does not say *which* interface has it, which is
/// enough here: the agent chose the address, so anything else holding it is a
/// problem in its own right.
pub fn address_is_local(address: std::net::IpAddr) -> bool {
    let bound = std::net::UdpSocket::bind((address, 0)).is_ok();
    #[cfg(all(feature = "tun-device", target_os = "windows"))]
    if !bound && let Ok(interfaces) = std::panic::catch_unwind(netdev::get_interfaces) {
        for iface in interfaces {
            if iface.is_up() {
                match address {
                    std::net::IpAddr::V4(v4) => {
                        if iface.ipv4.iter().any(|ip| ip.addr() == v4) {
                            return true;
                        }
                    }
                    std::net::IpAddr::V6(v6) => {
                        if iface.ipv6.iter().any(|ip| ip.addr() == v6) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    bound
}

/// Creates [`MemoryTun`] devices.
#[derive(Debug, Clone, Default)]
pub struct MemoryTunFactory {
    created: Arc<std::sync::Mutex<Vec<Arc<MemoryTun>>>>,
    rules: Option<Arc<dyn super::hostrules::BroadcastHostRules>>,
}

impl MemoryTunFactory {
    /// Creates a factory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulate host rule outcomes alongside this in-memory interface.
    pub fn with_host_rules(mut self, rules: Arc<dyn super::hostrules::BroadcastHostRules>) -> Self {
        self.rules = Some(rules);
        self
    }

    /// The device created for an interface name, if any.
    pub fn device(&self, name: &str) -> Option<Arc<MemoryTun>> {
        let guard = match self.created.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard
            .iter()
            .find(|device| device.name() == name)
            .map(Arc::clone)
    }

    /// Every device created so far.
    pub fn devices(&self) -> Vec<Arc<MemoryTun>> {
        let guard = match self.created.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.clone()
    }
}

impl TunFactory for MemoryTunFactory {
    fn host_rules(&self) -> Option<Arc<dyn super::hostrules::BroadcastHostRules>> {
        self.rules.clone()
    }
    fn name(&self) -> &str {
        "memory"
    }

    /// Nothing here is on the host, which is the whole point of it.
    fn on_host(&self) -> bool {
        false
    }

    /// Closes the device so whatever is reading it stops.
    ///
    /// The device itself is kept, because a test asks what went through it
    /// after the agent that owned it has gone.
    fn destroy<'a>(&'a self, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Some(device) = self.device(name) {
                device.close();
            }
        })
    }

    fn create<'a>(
        &'a self,
        request: TunRequest,
    ) -> BoxFuture<'a, Result<Arc<dyn TunDevice>, OverlayError>> {
        Box::pin(async move {
            let device = MemoryTun::new(request.name, request.mtu);
            let mut guard = match self.created.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.push(Arc::clone(&device));
            Ok(device as Arc<dyn TunDevice>)
        })
    }
}

#[cfg(all(feature = "tun-device", not(target_os = "freebsd")))]
pub(crate) use system::open_tun;

#[cfg(all(feature = "tun-device", not(target_os = "freebsd")))]
mod system {
    use std::sync::Arc;

    use bytes::Bytes;
    use tokio::sync::Mutex;

    use super::{TunDevice, TunRequest};
    use crate::BoxFuture;
    use crate::overlay::OverlayError;

    /// A real TUN interface.
    ///
    /// On Linux it is created by opening `/dev/net/tun`, which needs
    /// `CAP_NET_ADMIN`; on Windows it is a Wintun adapter, which needs the
    /// process to be elevated and `wintun.dll` to be reachable. Either way
    /// [`open_tun`] is only ever called from
    /// [`provision`](super::super::provision), which holds whatever privilege
    /// the platform requires for the length of the call and no longer.
    ///
    /// It is deliberately **not** made persistent, so the operating system
    /// removes the interface when this value is dropped — however the process
    /// ends. (A Wintun adapter created this way is likewise torn down when the
    /// last handle to it closes, which the reader and writer below hold.)
    pub struct SystemTun {
        name: String,
        mtu: u32,
        reader: Mutex<tokio::io::ReadHalf<tun::AsyncDevice>>,
        writer: Mutex<tokio::io::WriteHalf<tun::AsyncDevice>>,
    }

    impl std::fmt::Debug for SystemTun {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("SystemTun")
                .field("name", &self.name)
                .field("mtu", &self.mtu)
                .finish()
        }
    }

    impl TunDevice for SystemTun {
        fn name(&self) -> &str {
            &self.name
        }

        fn mtu(&self) -> u32 {
            self.mtu
        }

        fn recv(&self) -> BoxFuture<'_, Option<Bytes>> {
            Box::pin(async move {
                use tokio::io::AsyncReadExt;
                let mut buffer = vec![0u8; self.mtu as usize + 64];
                let mut reader = self.reader.lock().await;
                match reader.read(&mut buffer).await {
                    Ok(0) => None,
                    Ok(read) => {
                        buffer.truncate(read);
                        Some(Bytes::from(buffer))
                    }
                    Err(err) => {
                        tracing::debug!(%err, "tun read failed");
                        None
                    }
                }
            })
        }

        fn send<'a>(&'a self, packet: Bytes) -> BoxFuture<'a, Result<(), OverlayError>> {
            Box::pin(async move {
                use tokio::io::AsyncWriteExt;
                let mut writer = self.writer.lock().await;
                writer
                    .write_all(&packet)
                    .await
                    .map_err(|err| OverlayError::Other(format!("tun write failed: {err}")))
            })
        }
    }

    /// Creates the TUN interface by opening it.
    ///
    /// Synchronous, and deliberately so: the caller holds a capability guard
    /// across this call, and such a guard must not span an `await` because
    /// Linux capabilities are per thread.
    pub(crate) fn open_tun(request: &TunRequest) -> Result<Arc<dyn TunDevice>, OverlayError> {
        // macOS mutates neither field below (it neither names the interface nor
        // sets a platform config), so `mut` is unused only there.
        #[cfg_attr(target_os = "macos", allow(unused_mut))]
        let mut config = tun::Configuration::default();
        // macOS names its tunnels `utunN` and assigns the unit number itself.
        // A name derived from the network id (`tsun…`) is not a legal utun
        // name, so there the kernel is left to choose and the real name is read
        // back below. Linux and Windows take the requested name verbatim.
        #[cfg(not(target_os = "macos"))]
        config.tun_name(&request.name);
        #[cfg(target_os = "linux")]
        config.platform_config(|platform| {
            // The crate's own root check is not the check we want: this holds
            // CAP_NET_ADMIN without being root. Whether the open succeeds is
            // the honest answer.
            platform.ensure_root_privileges(false);
        });
        // Packet information stays off, so reads and writes are raw IP
        // packets. `ip tuntap add ... mode tun` also defaults to no packet
        // information, so the flags match when attaching to one. The address
        // and MTU are left off the configuration on purpose: the provisioner
        // applies those to the interface separately, the same way on every
        // platform, so the plan stays the single source of what it carries.

        let device = tun::create_as_async(&config).map_err(|err| open_error(&request.name, err))?;

        // The interface name the operating system actually gave us: the
        // requested one everywhere except macOS, where the kernel chose the
        // utun unit and so the real name has to be read back off the device.
        #[cfg(target_os = "macos")]
        let name = {
            use tun::AbstractDevice;
            device.tun_name().unwrap_or_else(|_| request.name.clone())
        };
        #[cfg(not(target_os = "macos"))]
        let name = request.name.clone();

        let (reader, writer) = tokio::io::split(device);
        let device: Arc<dyn TunDevice> = Arc::new(SystemTun {
            name,
            mtu: request.mtu,
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
        });
        #[cfg(windows)]
        let device: Arc<dyn TunDevice> =
            Arc::new(crate::overlay::source::windows::ExitSourceTun::new(device));
        Ok(device)
    }

    fn open_error(name: &str, error: tun::Error) -> OverlayError {
        // Wintun preserves the Windows code in its I/O variant. Normalize it
        // before testing permissions; matching localized error text would
        // miss the same failure on another Windows language.
        #[cfg(target_os = "windows")]
        let error = match error {
            tun::Error::WintunError(error) => tun::Error::Io(error.into()),
            error => error,
        };
        let denied = match &error {
            tun::Error::Io(error) => {
                error.kind() == std::io::ErrorKind::PermissionDenied
                    || (cfg!(target_os = "windows")
                        && matches!(error.raw_os_error(), Some(5 | 740 | 1314)))
            }
            _ => false,
        };
        #[cfg(target_os = "macos")]
        if denied {
            return OverlayError::UtunDenied(format!(
                "permission denied creating utun for `{name}`: {error}. Use the installed Tsunagi service for a host interface; a per-user `tsng up` can serve an exit through sockets."
            ));
        }
        if denied {
            let hint = if cfg!(target_os = "windows") {
                "Open PowerShell or Command Prompt with 'Run as administrator' and \
                 start `tsng up` there."
            } else if cfg!(target_os = "linux") {
                "Start `tsng up` as root or grant CAP_NET_ADMIN with \
                 `sudo setcap cap_net_admin,cap_net_bind_service+p /path/to/tsunagi`."
            } else {
                "Start `tsng up` with the privileges required to create a TUN interface."
            };
            return OverlayError::Unavailable(format!(
                "permission denied while creating the TUN interface `{name}`. \
                 {hint} OS error: {error}"
            ));
        }
        OverlayError::Unavailable(format!(
            "cannot create the TUN interface `{name}`: {error}. {}",
            open_hint()
        ))
    }

    /// The platform-appropriate tail of a "cannot create the interface" error:
    /// what privilege it needs and the fallback that always works.
    fn open_hint() -> &'static str {
        #[cfg(target_os = "linux")]
        {
            "Creating one needs CAP_NET_ADMIN; grant it with `setcap cap_net_admin,cap_net_bind_service+p`, \
             or run with `--no-tun` to keep the tunnels off the operating system."
        }
        #[cfg(target_os = "windows")]
        {
            "Creating one needs an elevated process and `wintun.dll` on the search path; \
             run as Administrator with the DLL beside the executable, or run with `--no-tun` \
             to keep the tunnels off the operating system."
        }
        #[cfg(target_os = "macos")]
        {
            "Check the Tsunagi system service and the macOS interface configuration."
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            "Run with `--no-tun` to keep the tunnels off the operating system."
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_tun_permission_error_explains_how_to_start_the_agent() {
            let error = tun::Error::Io(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            let message = open_error("tsun0", error).to_string();
            assert!(message.contains("permission denied"), "{message}");
            assert!(message.contains("tsun0"), "{message}");
            assert!(message.contains("tsng up"), "{message}");
            #[cfg(target_os = "windows")]
            assert!(message.contains("Run as administrator"), "{message}");
            #[cfg(target_os = "linux")]
            assert!(message.contains("CAP_NET_ADMIN"), "{message}");
        }

        #[cfg(target_os = "windows")]
        #[test]
        fn wintun_access_and_elevation_errors_get_the_permission_hint() {
            for code in [5, 740, 1314] {
                let error = tun::Error::WintunError(std::io::Error::from_raw_os_error(code).into());
                let message = open_error("tsun0", error).to_string();
                assert!(message.contains("permission denied"), "{message}");
                assert!(message.contains("Run as administrator"), "{message}");
                assert!(message.contains(&format!("os error {code}")), "{message}");
                assert!(!message.contains("wintun.dll"), "{message}");
            }
        }

        #[test]
        fn other_tun_errors_keep_their_cause_without_claiming_access_was_denied() {
            let message = open_error("tsun0", tun::Error::InvalidName).to_string();
            assert!(message.contains("invalid device tun name"), "{message}");
            assert!(!message.contains("permission denied"), "{message}");
        }
    }
}
