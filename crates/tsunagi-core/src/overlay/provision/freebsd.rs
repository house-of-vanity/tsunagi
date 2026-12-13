//! FreeBSD clone interfaces created with ifconfig and opened through tun(4).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use netdev::ipnet::IpNet;
use tokio::process::Command;
use tokio::sync::{Mutex, watch};

use super::super::config::Cidr;
use super::super::tun::TunDevice;
use super::{Changes, InterfacePlan, InterfaceProvisioner, Provisioned};
use crate::{BoxFuture, overlay::OverlayError};

#[derive(Debug, Default)]
struct OwnedTun {
    device: Option<Arc<FreeBsdTun>>,
    mtu: Option<u32>,
    up: bool,
    addresses: BTreeSet<Cidr>,
    fib: u32,
    routes: BTreeMap<(u32, IpNet), Cidr>,
}

// The overlay still holds a device reference when factory.destroy runs.
// Release the descriptor before asking the kernel to destroy its clone.
#[derive(Debug)]
struct FreeBsdTun {
    name: String,
    mtu: u32,
    device: watch::Sender<Option<Arc<tokio_tun::Tun>>>,
}

impl TunDevice for FreeBsdTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> u32 {
        self.mtu
    }

    fn recv(&self) -> BoxFuture<'_, Option<Bytes>> {
        Box::pin(async move {
            let mut live = self.device.subscribe();
            let device = live.borrow_and_update().clone()?;
            let mut buffer = vec![0; self.mtu as usize + 64];
            let count = tokio::select! {
                _ = live.changed() => return None,
                result = device.recv(&mut buffer) => match result {
                    Ok(packet) => packet.len(),
                    Err(error) => {
                        tracing::debug!(%error, "FreeBSD TUN read failed");
                        return None;
                    }
                },
            };
            buffer.truncate(count);
            Some(buffer.into())
        })
    }

    fn send<'a>(&'a self, packet: Bytes) -> BoxFuture<'a, Result<(), OverlayError>> {
        Box::pin(async move {
            let mut live = self.device.subscribe();
            let device = live
                .borrow_and_update()
                .clone()
                .ok_or_else(|| OverlayError::Unavailable("TUN device is closed".into()))?;
            tokio::select! {
                _ = live.changed() => Err(OverlayError::Unavailable("TUN device is closed".into())),
                result = device.send(packet.as_ref()) => result.map_err(|error| OverlayError::Other(format!("FreeBSD TUN write: {error}"))),
            }
        })
    }
}

/// Provisions FreeBSD TUN clones created by this agent.
#[derive(Debug, Default)]
pub struct FreeBsdProvisioner {
    owned: Mutex<BTreeMap<String, OwnedTun>>,
}

async fn command(program: &str, args: &[&str]) -> Result<String, OverlayError> {
    let mut command = Command::new(program);
    command.args(args).env("LC_ALL", "C").kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(5), command.output())
        .await
        .map_err(|_| OverlayError::Unavailable(format!("{program} {} timed out", args.join(" "))))?
        .map_err(|error| OverlayError::Unavailable(format!("{program}: {error}")))?;
    if !output.status.success() {
        return Err(OverlayError::Unavailable(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().into())
}

fn family(cidr: Cidr) -> (&'static str, &'static str, u8) {
    match cidr.addr {
        IpAddr::V4(_) => ("inet", "-inet", 32),
        IpAddr::V6(_) => ("inet6", "-inet6", 128),
    }
}

fn tun_name(name: &str) -> bool {
    name.strip_prefix("tun")
        .is_some_and(|unit| !unit.is_empty() && unit.bytes().all(|byte| byte.is_ascii_digit()))
}

async fn configure(
    name: &str,
    plan: &InterfacePlan,
    owned: &mut OwnedTun,
) -> Result<Changes, OverlayError> {
    let wanted: BTreeSet<_> = plan.addresses.iter().copied().collect();
    let mut routes = BTreeMap::new();
    for &cidr in &wanted {
        if cidr.prefix_len < family(cidr).2 {
            let subnet = IpNet::new(cidr.addr, cidr.prefix_len)
                .map_err(|err| OverlayError::Unavailable(err.to_string()))?;
            for fib in [0, owned.fib] {
                routes.entry((fib, subnet.trunc())).or_insert(cidr);
            }
        }
    }

    let mut changes = Changes::default();
    if owned.mtu != Some(plan.mtu) {
        command("/sbin/ifconfig", &[name, "mtu", &plan.mtu.to_string()]).await?;
        owned.mtu = Some(plan.mtu);
        changes.set_mtu = owned.mtu;
    }
    for ((fib, subnet), source) in owned.routes.clone() {
        if routes.get(&(fib, subnet)) != Some(&source) {
            command(
                "/sbin/route",
                &[
                    "-n",
                    "delete",
                    family(source).1,
                    &subnet.to_string(),
                    "-interface",
                    name,
                    "-fib",
                    &fib.to_string(),
                ],
            )
            .await?;
            owned.routes.remove(&(fib, subnet));
        }
    }
    for cidr in owned
        .addresses
        .difference(&wanted)
        .copied()
        .collect::<Vec<_>>()
    {
        command(
            "/sbin/ifconfig",
            &[name, family(cidr).0, &cidr.addr.to_string(), "-alias"],
        )
        .await?;
        owned.addresses.remove(&cidr);
        changes.remove.push(cidr);
    }
    for cidr in wanted
        .difference(&owned.addresses)
        .copied()
        .collect::<Vec<_>>()
    {
        let (family, _, bits) = family(cidr);
        let address = cidr.addr.to_string();
        let host = format!("{address}/{bits}");
        command("/sbin/ifconfig", &[name, family, &host, &address, "alias"]).await?;
        owned.addresses.insert(cidr);
        changes.add.push(cidr);
    }
    if !owned.up {
        command("/sbin/ifconfig", &[name, "up"]).await?;
        owned.up = true;
        changes.bring_up = true;
    }
    for ((fib, subnet), source) in routes {
        if owned.routes.contains_key(&(fib, subnet)) {
            continue;
        }
        command(
            "/sbin/route",
            &[
                "-n",
                "add",
                family(source).1,
                &subnet.to_string(),
                "-interface",
                name,
                "-ifa",
                &source.addr.to_string(),
                "-fib",
                &fib.to_string(),
            ],
        )
        .await?;
        owned.routes.insert((fib, subnet), source);
    }
    Ok(changes)
}

impl InterfaceProvisioner for FreeBsdProvisioner {
    fn name(&self) -> &str {
        "freebsd-tun"
    }

    fn reconcile<'a>(
        &'a self,
        plan: &'a InterfacePlan,
    ) -> BoxFuture<'a, Result<Provisioned, OverlayError>> {
        Box::pin(async move {
            let mut owned = self.owned.lock().await;
            if let Some(state) = owned.get_mut(&plan.name) {
                return Ok(Provisioned {
                    changes: configure(&plan.name, plan, state).await?,
                    device: None,
                });
            }

            let fib = super::super::hostrules::freebsd::process_fib()
                .await
                .map_err(OverlayError::Unavailable)?;
            let name = command("/sbin/ifconfig", &["tun", "create"]).await?;
            if !tun_name(&name) {
                return Err(OverlayError::Unavailable(format!(
                    "unexpected TUN clone name: {name}"
                )));
            }
            let mut state = OwnedTun {
                fib,
                ..OwnedTun::default()
            };
            let result = async {
                // Open only the clone we just created. tokio-tun enables
                // TUNSIFHEAD and translates the kernel's address-family prefix.
                let device =
                    tokio_tun::Tun::builder()
                        .name(&name)
                        .build_one()
                        .map_err(|error| {
                            OverlayError::Unavailable(format!("open /dev/{name}: {error}"))
                        })?;
                let mut changes = configure(&name, plan, &mut state).await?;
                changes.create_link = true;
                let device = Arc::new(FreeBsdTun {
                    name: name.clone(),
                    mtu: plan.mtu,
                    device: watch::channel(Some(Arc::new(device))).0,
                });
                state.device = Some(Arc::clone(&device));
                Ok(Provisioned {
                    changes,
                    device: Some(device),
                })
            }
            .await;
            if result.is_ok() {
                owned.insert(name, state);
            } else if let Err(error) = command("/sbin/ifconfig", &[&name, "destroy"]).await {
                tracing::warn!(interface = %name, %error, "could not destroy failed TUN clone");
                owned.insert(name, state);
            }
            result
        })
    }

    fn remove<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<(), OverlayError>> {
        Box::pin(async move {
            let mut owned = self.owned.lock().await;
            if let Some(state) = owned.get_mut(name) {
                if let Some(device) = state.device.take() {
                    device.device.send_replace(None);
                }
                command("/sbin/ifconfig", &[name, "destroy"]).await?;
                owned.remove(name);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn only_kernel_tun_clone_names_are_accepted() {
        assert!(tun_name("tun42"));
        for name in ["tun", "tap0", "tun0\ntun1", "-tun0", "tun/0"] {
            assert!(!tun_name(name));
        }
    }

    #[tokio::test]
    async fn removing_an_unowned_interface_is_a_noop() -> Result<(), OverlayError> {
        FreeBsdProvisioner::default().remove("lo0").await
    }

    #[tokio::test]
    #[ignore = "requires root and a disposable FreeBSD host"]
    async fn clone_reconciles_ipv4_and_ipv6_and_closes_before_destroy() {
        let provisioner = FreeBsdProvisioner::default();
        let v4 = Cidr::new("198.18.51.1".parse().unwrap(), 24).unwrap();
        let v6 = Cidr::new("fd75:7375:1::1".parse().unwrap(), 64).unwrap();
        let created = provisioner
            .reconcile(&InterfacePlan::new("test", 1280, vec![v4, v6]))
            .await
            .unwrap();
        let device = created.device.unwrap();
        let name = device.name();
        let unchanged = provisioner
            .reconcile(&InterfacePlan::new(name, 1280, vec![v4, v6]))
            .await;
        let addresses = command("/sbin/ifconfig", &[name]).await;
        let packet = async {
            let socket = tokio::net::UdpSocket::bind("198.18.51.1:0").await?;
            socket.send_to(b"freebsd-tun", "198.18.51.2:30000").await?;
            while let Some(packet) = device.recv().await {
                if packet.ends_with(b"freebsd-tun") {
                    return Ok(true);
                }
            }
            Ok::<_, std::io::Error>(false)
        };
        let observed = tokio::time::timeout(Duration::from_secs(2), packet).await;
        // Reflect a real UDP datagram back into the kernel. Swapping the two
        // IPv6 addresses and UDP ports preserves the IPv6 UDP checksum.
        let ipv6 = async {
            let socket = tokio::net::UdpSocket::bind("[fd75:7375:1::1]:0").await?;
            socket
                .send_to(b"freebsd-ipv6", "[fd75:7375:1::2]:30000")
                .await?;
            while let Some(packet) = device.recv().await {
                if packet.ends_with(b"freebsd-ipv6") {
                    assert_eq!(packet[0] >> 4, 6);
                    assert_eq!(packet[6], 17);
                    let mut reply = packet.to_vec();
                    reply[8..40].rotate_left(16);
                    reply[40..44].rotate_left(2);
                    device.send(reply.into()).await.unwrap();
                    let mut payload = [0; 32];
                    let (size, sender) = socket.recv_from(&mut payload).await?;
                    assert_eq!(sender, "[fd75:7375:1::2]:30000".parse().unwrap());
                    assert_eq!(&payload[..size], b"freebsd-ipv6");
                    return Ok(());
                }
            }
            Err(std::io::Error::other("TUN closed during IPv6 exchange"))
        };
        let ipv6 = tokio::time::timeout(Duration::from_secs(4), ipv6).await;
        let removed = provisioner.remove(name).await;
        removed.unwrap();
        assert!(unchanged.unwrap().changes.is_empty());
        let addresses = addresses.unwrap();
        assert!(addresses.contains("198.18.51.1"));
        assert!(addresses.contains("fd75:7375:1::1"));
        assert!(observed.unwrap().unwrap());
        ipv6.unwrap().unwrap();
        assert!(command("/sbin/ifconfig", &[name]).await.is_err());
    }
}
