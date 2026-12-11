//! FreeBSD PF rules scoped to administrator-installed Tsunagi anchors.

use std::{collections::BTreeSet, process::Stdio, time::Duration};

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
    broadcast_routes: Mutex<BTreeSet<String>>,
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

fn offer_rules(interface: &str, uplink: &str, ranges: &[Ipv4Range]) -> String {
    let ranges = ranges
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let tag = format!("tsunagi-exit-{interface}");
    format!(
        "nat on {uplink} inet from {{ {ranges} }} to any tagged {tag} -> ({uplink})\n\
         pass in quick on {interface} inet from {{ {ranges} }} to ! self tag {tag} no state\n\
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
        "-interface",
        interface,
    ]
    .map(str::to_string)
    .to_vec();
    if let Some(source) = source {
        args.extend(["-ifa".into(), source.to_string()]);
    }
    run("/sbin/route", args, None).await.map(|_| ())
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
            let mut routes = self.broadcast_routes.lock().await;
            let name = &plan.interface;
            let route = if interface_name(name) {
                let action = if routes.contains(name) {
                    "change"
                } else {
                    "add"
                };
                let result = broadcast_route(action, name, Some(plan.source)).await;
                if result.is_ok() {
                    routes.insert(name.clone());
                }
                outcome(result)
            } else {
                RuleOutcome::Failed("invalid overlay interface name".into())
            };
            let firewall = outcome(load(name, "broadcast", broadcast_rules(plan)).await);
            BroadcastRulesReport {
                plan: plan.clone(),
                route,
                firewall,
            }
        })
    }

    fn clear<'a>(&'a self, interface: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut routes = self.broadcast_routes.lock().await;
            if routes.contains(interface) {
                match broadcast_route("delete", interface, None).await {
                    Ok(()) => {
                        routes.remove(interface);
                    }
                    Err(error) => {
                        tracing::warn!(%interface, %error, "could not remove broadcast route")
                    }
                }
            }
            if let Err(error) = load(interface, "broadcast", String::new()).await {
                tracing::warn!(%interface, %error, "could not clear broadcast PF anchor");
            }
        })
    }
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
        offer_rules(&plan.interface, uplink, &plan.offer),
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
            ExitHostReport {
                offer: plan
                    .offer
                    .iter()
                    .map(|&range| (range, outcome(result.clone())))
                    .collect(),
                forwarding,
                client: plan.client.then(|| {
                    RuleOutcome::Failed(
                        "FreeBSD exit client routing is unavailable in this build".into(),
                    )
                }),
            }
        })
    }

    fn clear<'a>(&'a self, interface: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _guard = self.exit.lock().await;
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
        let rules = offer_rules("tun0", "vtnet0", &["10.1.0.0/24".parse().unwrap()]);
        assert!(rules.contains(
            "nat on vtnet0 inet from { 10.1.0.0/24 } to any tagged tsunagi-exit-tun0 -> (vtnet0)"
        ));
        assert!(rules.contains("pass in quick on tun0 inet from { 10.1.0.0/24 } to ! self tag tsunagi-exit-tun0 no state"));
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
        let exit = load("lo0", "exit", offer_rules("lo0", "lo0", &[plan.range])).await;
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
