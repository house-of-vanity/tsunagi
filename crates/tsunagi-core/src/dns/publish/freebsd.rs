//! Register each authoritative mesh suffix as a stub in FreeBSD local-unbound.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use tokio::{process::Command, sync::Mutex};

use super::{DnsPublisher, PublishError, Published};
use crate::{BoxFuture, dns::ZoneName};

#[derive(Debug, Clone)]
struct Stub {
    servers: BTreeSet<SocketAddr>,
    insecure: bool,
    flush_pending: bool,
}

impl Stub {
    fn matches(&self, listed: &str) -> bool {
        let terms = listed.split_whitespace().collect::<Vec<_>>();
        let Some(addresses) = terms.strip_prefix(&["stub", "noprime"]) else {
            return false;
        };
        let addresses = addresses.strip_prefix(&["+i"]).unwrap_or(addresses);
        // list_stubs shows addresses without ports.
        let observed = addresses
            .iter()
            .map(|addr| addr.parse())
            .collect::<Result<BTreeSet<IpAddr>, _>>();
        observed.is_ok_and(|set| set == self.servers.iter().map(SocketAddr::ip).collect())
    }

    fn args(&self, operation: &str, domain: &str) -> Vec<String> {
        let mut args = vec![operation.into()];
        if self.insecure {
            args.push("+i".into());
        }
        args.push(domain.into());
        if operation == "stub_add" {
            args.extend(
                self.servers
                    .iter()
                    .map(|addr| format!("{}@{}", addr.ip(), addr.port())),
            );
        }
        args
    }
}

/// Publishes split DNS in the running, base-system local-unbound instance.
#[derive(Debug, Default)]
pub struct LocalUnboundPublisher {
    owned: Mutex<BTreeMap<String, Stub>>,
    config: Option<PathBuf>,
}

impl LocalUnboundPublisher {
    async fn control(&self, args: &[String]) -> Result<String, PublishError> {
        let mut command = Command::new("/usr/sbin/local-unbound-control");
        if let Some(config) = &self.config {
            command.arg("-c").arg(config);
        }
        command.args(args).env("LC_ALL", "C").kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(3), command.output())
            .await
            .map_err(|_| PublishError::Unavailable("local-unbound control timed out".into()))?
            .map_err(|err| {
                PublishError::Unavailable(format!("cannot run local-unbound-control: {err}"))
            })?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() || stdout.starts_with("error") {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(PublishError::Failed(format!(
                "local-unbound-control {} failed: {}. Check that local_unbound is running and this service can access its control socket",
                args.first().map_or("", String::as_str),
                if stderr.trim().is_empty() {
                    stdout.trim()
                } else {
                    stderr.trim()
                },
            )));
        }
        Ok(stdout.into_owned())
    }

    async fn query(&self, args: &[&str]) -> Result<String, PublishError> {
        self.control(&args.iter().map(|arg| (*arg).into()).collect::<Vec<_>>())
            .await
    }
}

fn domains(published: &Published) -> Result<BTreeSet<String>, PublishError> {
    published
        .domains
        .iter()
        .map(|name| {
            ZoneName::new(name)
                .map(|zone| format!("{}.", zone.as_str()))
                .map_err(|error| PublishError::Failed(error.to_string()))
        })
        .collect()
}

fn delegation_list(list: &str) -> BTreeMap<String, String> {
    list.lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once(char::is_whitespace)?;
            let (class, record) = rest.trim_start().split_once(char::is_whitespace)?;
            (class == "IN").then(|| (name.to_ascii_lowercase(), record.trim().into()))
        })
        .collect()
}

impl LocalUnboundPublisher {
    async fn remove(
        &self,
        owned: &mut BTreeMap<String, Stub>,
        live: &BTreeMap<String, String>,
        domain: &str,
    ) -> Result<(), PublishError> {
        if let Some(stub) = owned.get(domain) {
            if let Some(listed) = live.get(domain) {
                if !stub.matches(listed) {
                    owned.remove(domain);
                    return Ok(());
                }
                self.control(&stub.args("stub_remove", domain)).await?;
            }
            self.query(&["flush_zone", domain]).await?;
            owned.remove(domain);
        }
        Ok(())
    }
}

impl DnsPublisher for LocalUnboundPublisher {
    fn name(&self) -> &str {
        "local-unbound"
    }

    fn apply<'a>(&'a self, published: &'a Published) -> BoxFuture<'a, Result<(), PublishError>> {
        Box::pin(async move {
            let desired = domains(published)?;
            if desired.is_empty() {
                return self.revert().await;
            }
            let servers: BTreeSet<_> = published.servers.iter().copied().collect();
            if servers.is_empty()
                || servers
                    .iter()
                    .any(|addr| !addr.ip().is_loopback() || addr.port() == 0)
            {
                return Err(PublishError::Failed(
                    "local-unbound needs a bound loopback DNS server".into(),
                ));
            }

            let mut owned = self.owned.lock().await;
            let live = delegation_list(&self.query(&["list_stubs"]).await?);
            let forwards = delegation_list(&self.query(&["list_forwards"]).await?);
            let local_zones = self.query(&["list_local_zones"]).await?;
            let local: BTreeSet<_> = local_zones
                .lines()
                .filter_map(|line| line.split_whitespace().next())
                .map(str::to_ascii_lowercase)
                .collect();
            let loopback = self
                .query(&["get_option", "do-not-query-localhost"])
                .await?;
            if loopback.trim() != "no" {
                return Err(PublishError::Unavailable(
                    "set do-not-query-localhost: no in the local-unbound server configuration to allow mesh DNS on loopback".into(),
                ));
            }
            let insecure = self.query(&["list_insecure"]).await?;
            let insecure: BTreeSet<_> = insecure
                .split_whitespace()
                .map(|name| name.to_ascii_lowercase())
                .collect();

            let obsolete: Vec<_> = owned
                .keys()
                .filter(|name| !desired.contains(*name))
                .cloned()
                .collect();
            let mut result = Ok(());
            for domain in obsolete {
                result = result.and(self.remove(&mut owned, &live, &domain).await);
            }
            for domain in desired {
                let current = live.get(&domain);
                let ours = owned
                    .get(&domain)
                    .filter(|stub| current.is_some_and(|listed| stub.matches(listed)));
                if forwards.contains_key(&domain)
                    || local.contains(&domain)
                    || (current.is_some() && ours.is_none())
                {
                    owned.remove(&domain);
                    result = result.and(Err(PublishError::Failed(format!(
                        "local-unbound already has a delegation for {domain}; choose another mesh DNS suffix"
                    ))));
                    continue;
                }
                if ours.is_none_or(|stub| stub.servers != servers) {
                    let stub = Stub {
                        servers: servers.clone(),
                        insecure: ours.is_some_and(|stub| stub.insecure)
                            || !insecure.contains(&domain),
                        flush_pending: true,
                    };
                    if let Err(error) = self.control(&stub.args("stub_add", &domain)).await {
                        result = result.and(Err(error));
                        continue;
                    }
                    owned.insert(domain.clone(), stub);
                }
                // Unbound keeps cached answers across runtime stub changes.
                // Clear this suffix once, retrying on the next reconciliation.
                if let Some(stub) = owned.get_mut(&domain)
                    && stub.flush_pending
                {
                    match self.query(&["flush_zone", &domain]).await {
                        Ok(_) => stub.flush_pending = false,
                        Err(error) => result = result.and(Err(error)),
                    }
                }
            }
            result
        })
    }

    fn revert(&self) -> BoxFuture<'_, Result<(), PublishError>> {
        Box::pin(async move {
            let mut owned = self.owned.lock().await;
            if owned.is_empty() {
                return Ok(());
            }
            let live = delegation_list(&self.query(&["list_stubs"]).await?);
            let mut result = Ok(());
            for domain in owned.keys().cloned().collect::<Vec<_>>() {
                result = result.and(self.remove(&mut owned, &live, &domain).await);
            }
            result
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn only_valid_suffixes_are_passed_to_unbound() {
        let mut published = Published {
            interface: "tun0".into(),
            servers: vec![],
            domains: vec!["Lab.Internal".into(), "lab.internal.".into()],
        };
        assert_eq!(
            domains(&published).unwrap(),
            BTreeSet::from(["lab.internal.".into()])
        );
        for domain in [".", "lab.internal\nforward", "+i", "bad..lab"] {
            published.domains = vec![domain.into()];
            assert!(domains(&published).is_err());
        }
    }

    #[test]
    fn stub_commands_preserve_ports_and_only_remove_the_insecure_flag_they_added() {
        let mut stub = Stub {
            servers: ["127.0.0.1:5354", "[::1]:5354"]
                .map(|addr| addr.parse().unwrap())
                .into(),
            insecure: true,
            flush_pending: false,
        };
        assert_eq!(
            stub.args("stub_add", "lab."),
            ["stub_add", "+i", "lab.", "127.0.0.1@5354", "::1@5354"]
        );
        assert_eq!(
            stub.args("stub_remove", "lab."),
            ["stub_remove", "+i", "lab."]
        );
        stub.insecure = false;
        assert_eq!(stub.args("stub_remove", "lab."), ["stub_remove", "lab."]);
    }

    #[test]
    fn existing_or_replaced_delegations_are_distinguishable() {
        let output = "LAB. IN stub noprime +i ::1 127.0.0.1\nexample. IN stub prime 192.0.2.1\n";
        let live = delegation_list(output);
        let stub = Stub {
            servers: ["127.0.0.1:5354", "[::1]:5354"]
                .map(|addr| addr.parse().unwrap())
                .into(),
            insecure: true,
            flush_pending: false,
        };
        assert!(stub.matches(&live["lab."]));
        assert!(!stub.matches(&live["example."]));
        assert!(!stub.matches("stub prime +i ::1 127.0.0.1"));
        assert!(!stub.matches("stub noprime +i ::1 127.0.0.2"));
    }

    #[tokio::test]
    async fn reverting_without_publication_does_not_contact_unbound() {
        LocalUnboundPublisher::default().revert().await.unwrap();
    }

    #[tokio::test]
    async fn private_unbound_resolves_mesh_and_preserves_unrelated_dns() {
        use crate::dns::{DnsServer, SharedZone, Zone, Zones};
        use simple_dns::{CLASS, Name, Packet, PacketFlag, QCLASS, QTYPE, Question, TYPE};
        use tokio::{
            net::UdpSocket,
            time::{Instant, sleep, timeout},
        };

        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("unbound.conf");
        let control_socket = dir.path().join("control");
        let port = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        std::fs::write(&config, format!(
            "server:\n  interface: 127.0.0.1@{port}\n  username: \"\"\n  chroot: \"\"\n\
             \x20 pidfile: \"\"\n  use-syslog: no\n  do-not-query-localhost: no\n\
             \x20 module-config: \"validator iterator\"\n  local-zone: \"outside.example.\" static\n\
             \x20 local-data: \"host.outside.example. A 192.0.2.9\"\n\
             remote-control:\n  control-enable: yes\n  control-interface: \"{}\"\n",
            control_socket.display()
        )).unwrap();
        let mut resolver = Command::new("/usr/sbin/local-unbound")
            .args(["-d", "-c"])
            .arg(&config)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let publisher = LocalUnboundPublisher {
            config: Some(config),
            ..LocalUnboundPublisher::default()
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                resolver.try_wait().unwrap().is_none(),
                "isolated resolver exited"
            );
            if control_socket.exists() && publisher.query(&["status"]).await.is_ok() {
                break;
            }
            assert!(Instant::now() < deadline, "isolated resolver did not start");
            sleep(Duration::from_millis(20)).await;
        }

        let zone = Zone::new(
            ZoneName::new("mesh.internal").unwrap(),
            [("node".into(), "198.18.30.5".parse().unwrap())],
        );
        let mesh = DnsServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            SharedZone::new(Zones::new([zone])),
        )
        .await
        .unwrap();
        let mut plan = Published {
            interface: "tun0".into(),
            servers: vec![mesh.local_addr()],
            domains: vec!["mesh.internal".into()],
        };
        publisher.apply(&plan).await.unwrap();
        publisher.apply(&plan).await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(("127.0.0.1", port)).await.unwrap();
        for domain in ["node.mesh.internal", "host.outside.example"] {
            let mut query = Packet::new_query(31);
            query.set_flags(PacketFlag::RECURSION_DESIRED);
            query.questions.push(Question::new(
                Name::new(domain).unwrap(),
                QTYPE::TYPE(TYPE::A),
                QCLASS::CLASS(CLASS::IN),
                false,
            ));
            client
                .send(&query.build_bytes_vec().unwrap())
                .await
                .unwrap();
            let mut buffer = [0; 512];
            let length = timeout(Duration::from_secs(3), client.recv(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            let reply = Packet::parse(&buffer[..length]).unwrap();
            assert_eq!(reply.answers.len(), 1, "{domain}: {reply:?}");
        }
        plan.domains.push("outside.example".into());
        assert!(
            publisher.apply(&plan).await.is_err(),
            "an existing local zone must be preserved"
        );
        publisher.revert().await.unwrap();
        assert!(
            !publisher
                .query(&["list_stubs"])
                .await
                .unwrap()
                .contains("mesh.internal.")
        );
        assert!(
            publisher
                .query(&["list_local_zones"])
                .await
                .unwrap()
                .contains("outside.example.")
        );
        assert!(
            !publisher
                .query(&["dump_cache"])
                .await
                .unwrap()
                .contains("node.mesh.internal."),
            "withdrawing the stub must also withdraw cached mesh answers"
        );
        resolver.kill().await.unwrap();
    }
}
