//! What the tray icon shows: whether the agent has anybody to talk to, and
//! whether this device sends its traffic through an exit node.
//!
//! The tray process has no window and no event loop of its own to poll from,
//! so a thread asks the agent on an interval and hands each answer to a
//! callback, which puts it where the platform wants it.

use std::time::Duration;

use tsunagi::ipc::{self, StatusReport};

use crate::agent::resolve_socket;

/// How often the agent is asked.
const INTERVAL: Duration = Duration::from_secs(3);

/// What the icon says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Health {
    /// Nobody is connected, or the agent cannot be reached, or the exit node
    /// this device uses is gone, which blocks its traffic.
    Disconnected,
    /// Agent is healthy and can accept its first peer.
    Ready,
    /// Connected, nothing out of the ordinary.
    Connected,
    /// The shared host interface could not apply its addresses or routes.
    InterfaceError,
    /// At least one configured network is blocked by an overlapping active range.
    RangeConflict,
    /// This device's traffic leaves through an exit node, and that works.
    ExitNode,
}

impl Health {
    /// The state a status report amounts to; `None` is an agent that did not
    /// answer.
    pub(crate) fn of(report: Option<&StatusReport>) -> Self {
        let Some(report) = report else {
            return Self::Disconnected;
        };
        if report.overlay_config_error.is_some() {
            return Self::InterfaceError;
        }
        if report
            .networks
            .iter()
            .any(|network| network.auto_start && !network.range_conflicts.is_empty())
        {
            return Self::RangeConflict;
        }
        if report
            .networks
            .iter()
            .all(|network| network.peers.is_empty() && network.exit.via.is_none())
        {
            return Self::Ready;
        }
        match report
            .networks
            .iter()
            .find(|network| network.exit.via.is_some())
        {
            Some(network) if network.exit.via_online => Self::ExitNode,
            Some(_) => Self::Disconnected,
            None => Self::Connected,
        }
    }

    /// The tooltip of the icon.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Disconnected => "Tsunagi: disconnected",
            Self::Ready => "Tsunagi: ready",
            Self::Connected => "Tsunagi: connected",
            Self::InterfaceError => "Tsunagi: overlay interface configuration failed",
            Self::RangeConflict => "Tsunagi: network range conflict; open to switch networks",
            Self::ExitNode => "Tsunagi: using an exit node",
        }
    }
}

/// Starts asking the agent, and calls `notify` with every answer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct TrayStatus {
    pub(crate) health: Health,
    pub(crate) airs: bool,
    pub(crate) request: Option<[u8; 16]>,
}

pub(crate) fn spawn(notify: impl Fn(TrayStatus) + Send + 'static) {
    let spawned = std::thread::Builder::new()
        .name("tray-status".into())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            loop {
                let (report, group) = runtime.block_on(async {
                    let socket = resolve_socket();
                    tokio::join!(
                        async {
                            tokio::time::timeout(INTERVAL, ipc::request_status(resolve_socket()))
                                .await
                                .ok()
                                .and_then(Result::ok)
                        },
                        async {
                            tokio::time::timeout(
                                INTERVAL,
                                ipc::device_group(&socket, tsunagi::identity::GroupAction::List),
                            )
                            .await
                            .ok()
                            .and_then(Result::ok)
                        }
                    )
                });
                let mut health = Health::of(report.as_ref());
                if health == Health::Ready
                    && group
                        .as_ref()
                        .is_some_and(|g| g.members.iter().any(|d| d.online))
                {
                    health = Health::Connected;
                }
                notify(TrayStatus {
                    health,
                    airs: group.as_ref().is_some_and(|g| g.plugins.airs),
                    request: group
                        .as_ref()
                        .and_then(|g| g.invites.iter().find(|i| i.incoming).map(|i| i.nonce)),
                });
                std::thread::sleep(INTERVAL);
            }
        });
    if let Err(err) = spawned {
        eprintln!("cannot watch the agent for the tray icon: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tsunagi::ipc::{ExitReport, NetworkReport, PeerReport};

    fn network(peers: usize, exit: ExitReport) -> NetworkReport {
        NetworkReport {
            peers: vec![PeerReport::default(); peers],
            exit,
            ..Default::default()
        }
    }

    fn report(networks: Vec<NetworkReport>) -> StatusReport {
        StatusReport {
            networks,
            ..Default::default()
        }
    }

    #[test]
    fn a_host_interface_error_is_visible_even_with_connected_peers() {
        let mut status = report(vec![network(2, ExitReport::default())]);
        status.overlay_config_error = Some("utun5: could not install subnet route".into());
        assert_eq!(Health::of(Some(&status)), Health::InterfaceError);
        status.overlay_config_error = None;
        assert_eq!(Health::of(Some(&status)), Health::Connected);
    }

    #[test]
    fn overlapping_networks_are_visible_even_while_other_peers_are_connected() {
        let mut blocked = NetworkReport {
            auto_start: true,
            ..Default::default()
        };
        blocked
            .range_conflicts
            .push(tsunagi::ipc::RangeConflictReport {
                name: "other".into(),
                network_id: "other-id".into(),
                range: "10.90.0.0/16".into(),
            });
        let status = report(vec![network(2, ExitReport::default()), blocked]);
        assert_eq!(Health::of(Some(&status)), Health::RangeConflict);
        assert!(Health::RangeConflict.label().contains("switch networks"));
    }

    #[test]
    fn a_running_singleton_is_ready_and_an_unreachable_agent_is_disconnected() {
        assert_eq!(Health::of(None), Health::Disconnected);
        assert_eq!(Health::of(Some(&report(vec![]))), Health::Ready);
        assert_eq!(
            Health::of(Some(&report(vec![network(0, ExitReport::default())]))),
            Health::Ready
        );
    }

    #[test]
    fn a_connection_in_any_network_is_the_blue_state() {
        let status = report(vec![
            network(0, ExitReport::default()),
            network(2, ExitReport::default()),
        ]);
        assert_eq!(Health::of(Some(&status)), Health::Connected);
    }

    #[test]
    fn an_exit_node_in_use_is_green_while_it_works_and_red_once_it_is_gone() {
        let using = |online| ExitReport {
            via: Some("abc".into()),
            via_online: online,
            ..Default::default()
        };
        assert_eq!(
            Health::of(Some(&report(vec![network(1, using(true))]))),
            Health::ExitNode
        );
        assert_eq!(
            Health::of(Some(&report(vec![network(1, using(false))]))),
            Health::Disconnected
        );
    }
}
