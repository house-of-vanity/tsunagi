//! FreeBSD PF rules scoped to administrator-installed Tsunagi anchors.

use std::{process::Stdio, time::Duration};

use tokio::{io::AsyncWriteExt, process::Command, sync::Mutex};

use super::{
    BroadcastHostRules, BroadcastRulesPlan, BroadcastRulesReport, ExitHostPlan, ExitHostReport,
    ExitHostRules, RuleOutcome,
};
use crate::{BoxFuture, state::Ipv4Range};

const BROADCAST: &str = "255.255.255.255";

/// Manages broadcast and exit offer rules on FreeBSD.
#[derive(Debug, Default)]
pub struct FreeBsdHostRules {
    broadcast: Mutex<()>,
    exit: Mutex<()>,
}

fn interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

async fn run(
    program: &'static str,
    args: Vec<String>,
    input: Option<String>,
) -> Result<String, String> {
    let mut command = Command::new(program);
    command.args(&args).env("LC_ALL", "C").kill_on_drop(true);
    let operation = async {
        let output = if let Some(input) = input {
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|error| error.to_string())?;
            let mut stdin = child.stdin.take().ok_or("missing command stdin")?;
            let (output, written) = tokio::join!(child.wait_with_output(), async move {
                stdin.write_all(input.as_bytes()).await
            });
            let output = output.map_err(|error| error.to_string())?;
            if output.status.success() {
                written.map_err(|error| error.to_string())?;
            }
            output
        } else {
            command.output().await.map_err(|error| error.to_string())?
        };
        if !output.status.success() {
            return Err(format!(
                "{program} {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    };
    tokio::time::timeout(Duration::from_secs(5), operation)
        .await
        .map_err(|_| format!("{program} {} timed out", args.join(" ")))?
}

async fn pf(args: &[&str], input: Option<String>) -> Result<String, String> {
    run(
        "/sbin/pfctl",
        args.iter().map(|arg| (*arg).into()).collect(),
        input,
    )
    .await
}

async fn load(interface: &str, group: &str, rules: String) -> Result<(), String> {
    if !interface_name(interface) {
        return Err("invalid overlay interface name".into());
    }
    let anchor = format!("tsunagi-{group}/{interface}");
    if !rules.is_empty() {
        let info = pf(&["-si"], None).await?;
        if !info.lines().any(|line| line.starts_with("Status: Enabled")) {
            return Err("enable PF before applying Tsunagi rules".into());
        }
        let hook = format!("\"tsunagi-{group}/*\"");
        let filter = pf(&["-sr"], None).await?;
        if !has_hook(&filter, "anchor", &hook) {
            return Err(format!("add anchor {hook} to the active PF filter rules"));
        }
        if group == "exit" {
            let nat = pf(&["-sn"], None).await?;
            if !has_hook(&nat, "nat-anchor", &hook) {
                return Err(format!(
                    "add nat-anchor {hook} to the active PF translation rules"
                ));
            }
        }
    }
    pf(&["-a", &anchor, "-f", "-"], Some(rules)).await?;
    Ok(())
}

fn has_hook(list: &str, kind: &str, name: &str) -> bool {
    list.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some(kind) && words.next() == Some(name)
    })
}

fn broadcast_rules(plan: &BroadcastRulesPlan) -> String {
    format!(
        "pass in quick on {} inet proto udp from {} to {} no state label \"{}\"\n",
        plan.interface,
        plan.range,
        plan.source,
        plan.tag()
    )
}

fn offer_rules(interface: &str, uplink: &str, ranges: &[Ipv4Range], fib: u32) -> String {
    let ranges = ranges
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let tag = format!("tsunagi-exit-{interface}");
    format!(
        "nat on {uplink} inet from {{ {ranges} }} to any tagged {tag} -> ({uplink}:0)\n\
         pass in quick on {interface} inet from {{ {ranges} }} to ! (self) tag {tag} no state rtable {fib}\n\
         pass out quick on {uplink} inet tag {tag} tagged {tag} keep state (if-bound) label \"{tag}\"\n\
         pass out quick on {interface} inet to {{ {ranges} }} tagged {tag} no state\n"
    )
}

async fn broadcast_route(
    action: &str,
    interface: &str,
    source: Option<std::net::Ipv4Addr>,
) -> Result<(), String> {
    let mut args = [
        "-n",
        action,
        "-inet",
        "-host",
        BROADCAST,
        "-proto1",
        "-interface",
        interface,
        "-fib",
        "0",
    ]
    .map(str::to_string)
    .to_vec();
    if let Some(source) = source {
        args.extend(["-ifa".into(), source.to_string()]);
    }
    run("/sbin/route", args, None).await.map(|_| ())
}

fn owns_host_route(route: &str, interface: &str, destination: &str) -> bool {
    field(route, "interface") == Some(interface)
        && field(route, "destination") == Some(destination)
        && route_flag(route, "HOST")
        && route_flag(route, "PROTO1")
}

async fn sync_broadcast_route(
    interface: &str,
    source: Option<std::net::Ipv4Addr>,
) -> Result<(), String> {
    if !interface_name(interface) {
        return Err("invalid overlay interface name".into());
    }
    let route = lookup_route("-inet", BROADCAST).await?;
    let owned = route
        .as_deref()
        .is_some_and(|route| owns_host_route(route, interface, BROADCAST));
    let action = match (source, owned) {
        (Some(_), true) => "change",
        (Some(_), false) => "add",
        (None, true) => "delete",
        (None, false) => return Ok(()),
    };
    broadcast_route(action, interface, source).await
}

fn outcome(result: Result<(), String>) -> RuleOutcome {
    match result {
        Ok(()) => RuleOutcome::Applied,
        Err(error) => RuleOutcome::Failed(error),
    }
}

impl BroadcastHostRules for FreeBsdHostRules {
    fn name(&self) -> &str {
        "freebsd-pf"
    }

    fn exit_rules(&self) -> Option<&dyn ExitHostRules> {
        Some(self)
    }

    fn apply<'a>(&'a self, plan: &'a BroadcastRulesPlan) -> BoxFuture<'a, BroadcastRulesReport> {
        Box::pin(async move {
            let _guard = self.broadcast.lock().await;
            let name = &plan.interface;
            let route = outcome(sync_broadcast_route(name, Some(plan.source)).await);
            let firewall = outcome(load(name, "broadcast", broadcast_rules(plan)).await);
            BroadcastRulesReport {
                plan: plan.clone(),
                route,
                firewall,
            }
        })
    }

    fn retry_firewall<'a>(
        &'a self,
        plan: &'a BroadcastRulesPlan,
    ) -> BoxFuture<'a, Option<RuleOutcome>> {
        Box::pin(async move {
            let _guard = self.broadcast.lock().await;
            Some(outcome(
                load(&plan.interface, "broadcast", broadcast_rules(plan)).await,
            ))
        })
    }

    fn clear<'a>(&'a self, interface: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _guard = self.broadcast.lock().await;
            if let Err(error) = sync_broadcast_route(interface, None).await {
                tracing::warn!(%interface, %error, "could not clear broadcast route");
            }
            if let Err(error) = load(interface, "broadcast", String::new()).await {
                tracing::warn!(%interface, %error, "could not clear broadcast PF anchor");
            }
        })
    }
}

// Keep the daemon in its administrator-configured physical FIB. Split defaults
// in FIB 0 then cover local applications without rerouting carrier sockets.
// IPv6 goes to the same TUN, where only known overlay destinations are routed.
const CLIENT_ROUTES: [(&str, &str); 4] = [
    ("-inet6", "::/1"),
    ("-inet6", "8000::/1"),
    ("-inet", "0.0.0.0/1"),
    ("-inet", "128.0.0.0/1"),
];

fn field<'a>(output: &'a str, key: &str) -> Option<&'a str> {
    output
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(name, value)| (name.trim() == key).then(|| value.trim()))
}

pub(crate) async fn process_fib() -> Result<u32, String> {
    run(
        "/sbin/sysctl",
        vec!["-n".into(), "net.my_fibnum".into()],
        None,
    )
    .await?
    .trim()
    .parse()
    .map_err(|_| "invalid net.my_fibnum".into())
}

pub(crate) async fn check_client_fib() -> Result<(), String> {
    let fib = process_fib().await?;
    if fib == 0 {
        return Err("configure a separate physical FIB and start the agent with tsunagi_fib or setfib before selecting an exit".into());
    }
    // The RIB queried by route(8) can already contain the split defaults
    // while a batched forwarding table still sends packets to the uplink.
    // Only the synchronous radix lookups consult that same RIB immediately.
    let algorithms = run(
        "/usr/sbin/setfib",
        [
            "0",
            "/sbin/sysctl",
            "-n",
            "net.route.algo.inet.algo",
            "net.route.algo.inet6.algo",
        ]
        .map(String::from)
        .to_vec(),
        None,
    )
    .await?;
    if !algorithms.lines().eq(["radix4", "radix6"]) {
        return Err("FreeBSD exit clients require synchronous lookups in FIB 0: set net.route.algo.inet.algo=radix4 and net.route.algo.inet6.algo=radix6 in /etc/sysctl.conf and apply them with setfib 0 sysctl before selecting an exit".into());
    }
    let route = run(
        "/sbin/route",
        ["-n", "get", "-inet", "default"].map(String::from).to_vec(),
        None,
    )
    .await?;
    if field(&route, "interface").is_none_or(|name| !interface_name(name)) {
        return Err(format!(
            "configure a physical default route in the agent's FIB {fib}"
        ));
    }
    Ok(())
}

fn owns_client_route(route: &str, interface: &str, prefix: &str) -> bool {
    field(route, "interface") == Some(interface)
        && field(route, "destination") == prefix.strip_suffix("/1")
        && field(route, "mask")
            == Some(if prefix.contains(':') {
                "8000::"
            } else {
                "128.0.0.0"
            })
        && route_flag(route, "PROTO1")
}

fn route_flag(route: &str, flag: &str) -> bool {
    field(route, "flags").is_some_and(|flags| {
        flags
            .trim_matches(['<', '>'])
            .split(',')
            .any(|value| value == flag)
    })
}

async fn owns_route(interface: &str, family: &str, prefix: &str) -> Result<bool, String> {
    Ok(lookup_route(family, prefix)
        .await?
        .as_deref()
        .is_some_and(|route| owns_client_route(route, interface, prefix)))
}

async fn lookup_route(family: &str, prefix: &str) -> Result<Option<String>, String> {
    let args = ["-n", "get", family, prefix, "-fib", "0"]
        .map(String::from)
        .to_vec();
    match run("/sbin/route", args, None).await {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.contains("route has not been found") => Ok(None),
        Err(error) => Err(error),
    }
}

async fn client_route(
    action: &str,
    family: &str,
    prefix: &str,
    interface: &str,
    source: Option<std::net::Ipv4Addr>,
) -> Result<(), String> {
    let mut args = [
        "-n",
        action,
        family,
        prefix,
        "-interface",
        interface,
        "-proto1",
        "-fib",
        "0",
    ]
    .map(String::from)
    .to_vec();
    if family == "-inet"
        && let Some(source) = source
    {
        args.extend(["-ifa".into(), source.to_string()]);
    }
    run("/sbin/route", args, None).await.map(|_| ())
}

async fn clear_client(interface: &str) -> Result<(), String> {
    if !interface_name(interface) {
        return Err("invalid overlay interface name".into());
    }
    let mut result = Ok(());
    for (family, prefix) in CLIENT_ROUTES {
        match owns_route(interface, family, prefix).await {
            Ok(true) => {
                result = result.and(client_route("delete", family, prefix, interface, None).await)
            }
            Ok(false) => {}
            Err(error) => result = result.and(Err(error)),
        }
    }
    result
}

async fn client_routes(plan: &ExitHostPlan) -> Result<(), String> {
    let interface = plan.interface.as_str();
    if !interface_name(interface) {
        return Err("invalid overlay interface name".into());
    }
    check_client_fib().await?;
    let source = plan
        .client_source
        .ok_or("no IPv4 address in the selected exit network")?;
    // Add is exclusive. Only change an existing route carrying our tag on
    // this clone; an administrator's more-specific or split routes survive.
    let mut added = Vec::new();
    for (family, prefix) in CLIENT_ROUTES {
        let install = async {
            if owns_route(interface, family, prefix).await? {
                if family == "-inet" {
                    client_route("change", family, prefix, interface, Some(source)).await?;
                }
            } else {
                client_route("add", family, prefix, interface, Some(source)).await?;
                added.push((family, prefix));
            }
            Ok(())
        }
        .await;
        if let Err(error) = install {
            for (family, prefix) in added.into_iter().rev() {
                if owns_route(interface, family, prefix).await == Ok(true)
                    && let Err(reason) =
                        client_route("delete", family, prefix, interface, None).await
                {
                    tracing::warn!(%reason, %prefix, "could not roll back exit route");
                }
            }
            return Err(error);
        }
    }
    Ok(())
}

async fn clear_offer(interface: &str) -> Result<(), String> {
    load(interface, "exit", String::new()).await?;
    let label = format!("tsunagi-exit-{interface}");
    pf(&["-k", "label", "-k", &label], None).await?;
    Ok(())
}

async fn offer(plan: &ExitHostPlan, forwarding: Option<bool>) -> Result<(), String> {
    if plan.offer.is_empty() {
        return clear_offer(&plan.interface).await;
    }
    if forwarding != Some(true) {
        return Err(
            "enable IPv4 forwarding with net.inet.ip.forwarding=1 before offering an exit".into(),
        );
    }
    let default = run(
        "/sbin/route",
        ["-n", "get", "-inet", "default"]
            .map(str::to_string)
            .to_vec(),
        None,
    )
    .await?;
    let uplink = default
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface:").map(str::trim))
        .filter(|name| interface_name(name) && *name != plan.interface)
        .ok_or("no physical IPv4 default interface is available")?;
    load(
        &plan.interface,
        "exit",
        offer_rules(&plan.interface, uplink, &plan.offer, process_fib().await?),
    )
    .await
}

impl ExitHostRules for FreeBsdHostRules {
    fn apply<'a>(&'a self, plan: &'a ExitHostPlan) -> BoxFuture<'a, ExitHostReport> {
        Box::pin(async move {
            let _guard = self.exit.lock().await;
            let forwarding = run(
                "/sbin/sysctl",
                vec!["-n".into(), "net.inet.ip.forwarding".into()],
                None,
            )
            .await
            .ok()
            .map(|value| value.trim() == "1");
            let result = offer(plan, forwarding).await;
            if let Err(ref error) = result {
                tracing::debug!(interface = %plan.interface, %error, "FreeBSD exit offer could not be applied");
                if let Err(clear_error) = clear_offer(&plan.interface).await {
                    tracing::warn!(interface = %plan.interface, %clear_error, "could not clear exit PF anchor");
                }
            }
            let client = if plan.client {
                Some(outcome(client_routes(plan).await))
            } else {
                if let Err(error) = clear_client(&plan.interface).await {
                    tracing::warn!(%error, "could not clear FreeBSD exit routes");
                }
                None
            };
            ExitHostReport {
                offer: plan
                    .offer
                    .iter()
                    .map(|&range| (range, outcome(result.clone())))
                    .collect(),
                forwarding,
                client,
            }
        })
    }

    fn clear<'a>(&'a self, interface: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _guard = self.exit.lock().await;
            if let Err(error) = clear_client(interface).await {
                tracing::warn!(%interface, %error, "could not clear exit routes");
            }
            if let Err(error) = clear_offer(interface).await {
                tracing::warn!(%interface, %error, "could not clear exit PF anchor");
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_replaced_broadcast_route_belongs_to_its_new_owner() {
        let owned = "destination: 255.255.255.255\ninterface: tun3\nflags: <UP,HOST,PROTO1>";
        assert!(owns_host_route(owned, "tun3", BROADCAST));
        assert!(!owns_host_route(owned, "tun2", BROADCAST));
        assert!(!owns_host_route(
            &owned.replace(",PROTO1", ""),
            "tun3",
            BROADCAST
        ));
        assert!(!owns_host_route(
            &owned.replace("HOST", "STATIC"),
            "tun3",
            BROADCAST
        ));
    }

    #[tokio::test]
    #[ignore = "requires a disposable VNET, a TUN and a separate underlay FIB"]
    async fn client_routes_preserve_foreign_routes_and_undo_partial_installation() {
        let name = std::env::var("TSUNAGI_TEST_TUN").unwrap();
        let source = std::env::var("TSUNAGI_TEST_SOURCE")
            .unwrap()
            .parse()
            .unwrap();
        let route = |args: &[&str]| {
            let args = args.iter().map(|arg| arg.to_string()).collect();
            run("/sbin/route", args, None)
        };
        let plan = ExitHostPlan {
            interface: name.clone(),
            client: true,
            client_source: Some(source),
            ..Default::default()
        };
        route(&[
            "-n",
            "add",
            "-inet",
            "128.0.0.0/1",
            "-interface",
            "lo0",
            "-fib",
            "0",
        ])
        .await
        .unwrap();
        assert!(client_routes(&plan).await.is_err());
        for (family, prefix) in CLIENT_ROUTES {
            let got = route(&["-n", "get", family, prefix, "-fib", "0"]).await;
            assert!(!got.is_ok_and(|got| owns_client_route(&got, &name, prefix)));
        }
        let foreign = route(&["-n", "get", "-inet", "128.0.0.0/1", "-fib", "0"])
            .await
            .unwrap();
        assert_eq!(field(&foreign, "interface"), Some("lo0"));
        route(&["-n", "delete", "-inet", "128.0.0.0/1", "-fib", "0"])
            .await
            .unwrap();
        let algorithms = |ipv4: &str| {
            let arg = format!("net.route.algo.inet.algo={ipv4}");
            run(
                "/usr/sbin/setfib",
                vec!["0".into(), "/sbin/sysctl".into(), arg],
                None,
            )
        };
        algorithms("bsearch4").await.unwrap();
        let refused = client_routes(&plan).await;
        algorithms("radix4").await.unwrap();
        assert!(refused.unwrap_err().contains("radix4"));
        client_routes(&plan).await.unwrap();
        client_routes(&plan).await.unwrap();
        for (family, prefix) in CLIENT_ROUTES {
            let got = route(&["-n", "get", family, prefix, "-fib", "0"])
                .await
                .unwrap();
            assert!(owns_client_route(&got, &name, prefix));
        }
        // A UDP connect selects a real source without sending a packet. Probe
        // each split route using a new application socket in the default FIB.
        for destination in ["100.64.0.1:9", "198.51.100.10:9"] {
            let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
            socket2::SockRef::from(&socket).set_fib(0).unwrap();
            socket.connect(destination).unwrap();
            assert_eq!(socket.local_addr().unwrap().ip(), source);
        }
        clear_client(&name).await.unwrap();
        clear_client(&name).await.unwrap();
    }

    #[test]
    fn only_a_matching_wildcard_hook_activates_child_anchors() {
        let hook = "\"tsunagi-exit/*\"";
        assert!(has_hook("anchor \"tsunagi-exit/*\" all", "anchor", hook));
        assert!(!has_hook("anchor \"tsunagi-exit\" all", "anchor", hook));
        assert!(!has_hook(
            "nat-anchor \"tsunagi-exit/*\" all",
            "anchor",
            hook
        ));
        assert!(!interface_name("tun0\npass"));
    }

    #[test]
    fn broadcast_limits_the_udp_allowance_to_the_selected_network() {
        let plan = BroadcastRulesPlan {
            interface: "tun0".into(),
            source: "10.1.0.4".parse().unwrap(),
            range: "10.1.0.0/24".parse().unwrap(),
        };
        assert_eq!(
            broadcast_rules(&plan),
            "pass in quick on tun0 inet proto udp from 10.1.0.0/24 to 10.1.0.4 no state label \"tsunagi:tun0\"\n"
        );
    }

    #[test]
    fn offer_only_translates_tagged_overlay_traffic_on_the_uplink() {
        let rules = offer_rules("tun0", "vtnet0", &["10.1.0.0/24".parse().unwrap()], 1);
        assert!(rules.contains(
            "nat on vtnet0 inet from { 10.1.0.0/24 } to any tagged tsunagi-exit-tun0 -> (vtnet0:0)"
        ));
        assert!(rules.contains("pass in quick on tun0 inet from { 10.1.0.0/24 } to ! (self) tag tsunagi-exit-tun0 no state"));
    }

    #[tokio::test]
    async fn offer_requires_forwarding_before_invoking_pf() {
        let plan = ExitHostPlan {
            interface: "tun0".into(),
            offer: vec!["10.1.0.0/24".parse().unwrap()],
            ..ExitHostPlan::default()
        };
        assert!(
            offer(&plan, Some(false))
                .await
                .unwrap_err()
                .contains("net.inet.ip.forwarding")
        );
    }

    #[tokio::test]
    #[ignore = "requires an isolated FreeBSD host with the Tsunagi PF hooks enabled"]
    async fn pf_installs_and_clears_generated_rules() {
        let plan = BroadcastRulesPlan {
            interface: "lo0".into(),
            source: "10.1.0.4".parse().unwrap(),
            range: "10.1.0.0/24".parse().unwrap(),
        };
        let broadcast = load("lo0", "broadcast", broadcast_rules(&plan)).await;
        let exit = load("lo0", "exit", offer_rules("lo0", "lo0", &[plan.range], 0)).await;
        let filter = pf(&["-a", "tsunagi-broadcast/lo0", "-sr"], None).await;
        let nat = pf(&["-a", "tsunagi-exit/lo0", "-sn"], None).await;
        let cleared = clear_offer("lo0").await;
        let remaining_nat = pf(&["-a", "tsunagi-exit/lo0", "-sn"], None).await;
        let remaining_filter = pf(&["-a", "tsunagi-broadcast/lo0", "-sr"], None).await;
        let broadcast_cleared = load("lo0", "broadcast", String::new()).await;

        broadcast.unwrap();
        exit.unwrap();
        assert!(filter.unwrap().contains("proto udp"));
        assert!(nat.unwrap().contains("10.1.0.0/24"));
        cleared.unwrap();
        assert!(remaining_nat.unwrap().trim().is_empty());
        assert!(remaining_filter.unwrap().contains("tsunagi:lo0"));
        broadcast_cleared.unwrap();
    }
}
