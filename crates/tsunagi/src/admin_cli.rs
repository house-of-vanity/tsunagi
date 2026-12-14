//! Console administration uses the same running agent and IPC as the GUI.
use super::{PathArgs, control_socket};
use clap::{Args, Subcommand};
use std::path::PathBuf;
use tsunagi::{
    identity::{DeviceGroup, GroupAction, PairingCode, ProfileAction},
    ipc,
};

pub(super) type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Debug, Args)]
pub(super) struct Connection {
    #[command(flatten)]
    paths: PathArgs,
    /// Running agent's control socket.
    #[arg(long, global = true, env = "TSUNAGI_CONTROL_SOCKET")]
    control_socket: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long, global = true)]
    pub json: bool,
}
impl Connection {
    pub fn socket(&self) -> Result<PathBuf> {
        Ok(control_socket(
            &self.paths.resolve()?,
            self.control_socket.as_ref(),
            self.paths.state_dir.is_some(),
        ))
    }
    pub fn output(&self, value: &impl serde::Serialize, text: impl FnOnce()) -> Result<()> {
        if self.json {
            println!("{}", serde_json::to_string_pretty(value)?);
        } else {
            text();
        }
        Ok(())
    }
}
/// Exact ids win over names; all ambiguous names/prefixes fail without mutations.
pub(super) fn select(rows: &[(String, String)], wanted: &str, kind: &str) -> Result<usize> {
    let wanted = wanted.trim();
    let exact = rows.iter().any(|(id, _)| id == wanted);
    let matches: Vec<_> = rows
        .iter()
        .enumerate()
        .filter(|(_, (id, name))| {
            !wanted.is_empty()
                && if exact {
                    id == wanted
                } else {
                    name == wanted
                        || (!wanted.trim_end_matches('…').is_empty()
                            && id.starts_with(wanted.trim_end_matches('…')))
                }
        })
        .collect();
    if matches.len() == 1 {
        return Ok(matches[0].0);
    }
    let list = if matches.is_empty() {
        rows.iter().collect::<Vec<_>>()
    } else {
        matches.iter().map(|(_, r)| *r).collect()
    };
    Err(format!(
        "{} {kind} '{wanted}'. Available matches:\n{}",
        if matches.is_empty() {
            "Unknown"
        } else {
            "Ambiguous"
        },
        list.iter()
            .map(|(id, name)| format!("  {name}  {id}"))
            .collect::<Vec<_>>()
            .join("\n")
    )
    .into())
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  tsng profile\n  tsng profile create Work\n  tsng profile select Work\nAll AI commands use the active profile."
)]
pub(super) struct ProfileArgs {
    #[command(flatten)]
    connection: Connection,
    #[command(subcommand)]
    action: Option<ProfileCommand>,
}
#[derive(Debug, Subcommand)]
enum ProfileCommand {
    /// List profiles and mark the active one.
    List,
    /// Create a profile.
    Create { name: String },
    /// Switch the agent's active profile by name, id or unique prefix.
    Select { profile: String },
    /// Rename a profile across paired devices, preserving its identity and settings.
    Rename { profile: String, name: String },
    /// Delete a profile by name, id or unique prefix.
    Remove { profile: String },
}
pub(super) async fn profile(args: ProfileArgs) -> Result<()> {
    let socket = args.connection.socket()?;
    let view = ipc::profiles(&socket, ProfileAction::List).await?;
    let rows = view
        .entries
        .iter()
        .map(|p| (p.id.to_string(), p.name.clone()))
        .collect::<Vec<_>>();
    let action = match args.action.unwrap_or(ProfileCommand::List) {
        ProfileCommand::List => None,
        ProfileCommand::Create { name } => Some(ProfileAction::Create(name)),
        ProfileCommand::Select { profile } => Some(ProfileAction::Select(
            view.entries[select(&rows, &profile, "profile")?].id,
        )),
        ProfileCommand::Rename { profile, name } => Some(ProfileAction::Rename(
            view.entries[select(&rows, &profile, "profile")?].id,
            name,
        )),
        ProfileCommand::Remove { profile } => Some(ProfileAction::Delete(
            view.entries[select(&rows, &profile, "profile")?].id,
        )),
    };
    let view = if let Some(action) = action {
        ipc::profiles(&socket, action).await?
    } else {
        view
    };
    args.connection.output(&view, || {
        for p in &view.entries {
            println!(
                "{} {}  {}",
                if p.id == view.active { "*" } else { " " },
                p.name,
                p.id
            );
        }
    })
}

#[derive(Debug, Args)]
#[command(
    after_help = "On the existing device: tsng group code\nOn the new device: tsng group join INVITATION\nOn the existing device: tsng group, then tsng group accept DEVICE.\nInvitations expire after five minutes. No shared VPN is required."
)]
pub(super) struct GroupArgs {
    #[command(flatten)]
    connection: Connection,
    #[command(subcommand)]
    action: Option<GroupCommand>,
}
#[derive(Debug, Subcommand)]
enum GroupCommand {
    /// List members, candidate devices and exact pending invitations.
    List,
    /// Generate and display a single-use pairing code.
    Code,
    /// Cancel this device's pairing code.
    CancelCode,
    /// Request pairing. The device that issued the invitation accepts the request.
    Join {
        #[arg(value_parser=parse_code, conflicts_with="code_file", required_unless_present="code_file")]
        code: Option<PairingCode>,
        /// Read the code from a file instead of the process command line.
        #[arg(long)]
        code_file: Option<PathBuf>,
        /// Subscribe this device to vpn, airs, both (default), or none.
        #[arg(long,value_parser=parse_plugins)]
        plugins: Option<tsunagi::identity::Plugins>,
    },
    /// Change a persistent subscription on this device.
    Plugin {
        #[arg(value_enum)]
        plugin: PluginName,
        #[arg(value_enum)]
        state: Toggle,
    },

    /// Invite an authenticated candidate device to synchronize.
    Invite { device: String },
    /// Trust and accept an incoming invitation shown by group list.
    Accept(Invitation),
    /// Decline an incoming invitation or cancel an outgoing one.
    Dismiss(Invitation),
    /// End synchronization with a member.
    Unlink { device: String },
    /// Unlink a member and replace selected network credentials.
    Revoke {
        device: String,
        #[arg(long, required = true)]
        network: Vec<String>,
    },
    /// Leave the synchronization group.
    Leave,
}
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum PluginName {
    Vpn,
    Airs,
}
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum Toggle {
    On,
    Off,
}
fn parse_plugins(s: &str) -> std::result::Result<tsunagi::identity::Plugins, String> {
    let mut plugins = tsunagi::identity::Plugins {
        vpn: false,
        airs: false,
    };
    if s == "none" {
        return Ok(plugins);
    }
    for name in s.split(',') {
        match name {
            "vpn" => plugins.vpn = true,
            "airs" => plugins.airs = true,
            _ => return Err("Use vpn, airs, vpn,airs, or none".into()),
        }
    }
    Ok(plugins)
}
#[derive(Debug, Args)]
struct Invitation {
    device: String,
    /// Exact nonce from group list; required when a device has multiple invitations.
    #[arg(long)]
    nonce: Option<String>,
}
fn parse_code(value: &str) -> std::result::Result<PairingCode, String> {
    PairingCode::parse(value).map_err(|_| "Invalid pairing code".into())
}
pub(super) fn read_secret(
    path: &std::path::Path,
    max: usize,
) -> Result<zeroize::Zeroizing<String>> {
    use std::io::Read;
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    std::fs::File::open(path)?
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err("Secret file exceeds the size limit".into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "Secret file must contain UTF-8 text")?;
    Ok(zeroize::Zeroizing::new(
        text.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}
fn invitation(
    view: &DeviceGroup,
    selected: &Invitation,
    incoming: bool,
) -> Result<(iroh::EndpointId, [u8; 16])> {
    let rows: Vec<_> = view
        .invites
        .iter()
        .filter(|i| !incoming || i.incoming)
        .filter(|i| {
            selected
                .nonce
                .as_ref()
                .is_none_or(|n| hex::encode(i.nonce) == n.to_ascii_lowercase())
        })
        .collect();
    let keys = rows
        .iter()
        .map(|i| (i.device.id.to_string(), i.device.name.clone()))
        .collect::<Vec<_>>();
    let i = rows[select(
        &keys,
        &selected.device,
        "invitation (use --nonce to disambiguate)",
    )?];
    Ok((i.device.id, i.nonce))
}
pub(super) async fn group(args: GroupArgs) -> Result<()> {
    let socket = args.connection.socket()?;
    let mut view = ipc::device_group(&socket, GroupAction::List).await?;
    let member = |device: &str| -> Result<_> {
        let rows = view
            .members
            .iter()
            .map(|m| (m.id.to_string(), m.name.clone()))
            .collect::<Vec<_>>();
        Ok(view.members[select(&rows, device, "member")?].id)
    };
    let command = args.action.unwrap_or(GroupCommand::List);
    let reveal = matches!(command, GroupCommand::Code);
    let action = match command {
        GroupCommand::List => None,
        GroupCommand::Code => Some(GroupAction::CreateInvitation),
        GroupCommand::CancelCode => Some(GroupAction::CancelCode),
        GroupCommand::Join {
            code,
            code_file,
            plugins,
        } => {
            let code = match (code, code_file) {
                (Some(code), _) => code,
                (_, Some(path)) => parse_code(&read_secret(&path, PairingCode::MAX_LEN)?)?,
                _ => return Err("A pairing code is required".into()),
            };
            Some(match plugins {
                Some(plugins) if code.is_invitation() => GroupAction::JoinInvitation(code, plugins),
                Some(_) => return Err("Plugin selection requires a new invitation".into()),
                None => GroupAction::UseCode(code),
            })
        }
        GroupCommand::Plugin { plugin, state } => Some(GroupAction::SetPlugin(
            match plugin {
                PluginName::Vpn => tsunagi::identity::Plugin::Vpn,
                PluginName::Airs => tsunagi::identity::Plugin::Airs,
            },
            matches!(state, Toggle::On),
        )),
        GroupCommand::Invite { device } => {
            let rows = view
                .candidates
                .iter()
                .map(|d| (d.id.to_string(), d.name.clone()))
                .collect::<Vec<_>>();
            Some(GroupAction::Invite(
                view.candidates[select(&rows, &device, "candidate device")?].id,
            ))
        }
        GroupCommand::Accept(i) => {
            let (peer, nonce) = invitation(&view, &i, true)?;
            Some(GroupAction::Accept(peer, nonce))
        }
        GroupCommand::Dismiss(i) => {
            let (peer, nonce) = invitation(&view, &i, false)?;
            Some(GroupAction::Dismiss(peer, nonce))
        }
        GroupCommand::Unlink { device } => Some(GroupAction::Unlink(member(&device)?)),
        GroupCommand::Revoke { device, network } => {
            let networks = view
                .networks
                .iter()
                .map(|(id, name)| (id.to_string(), name.clone()))
                .collect::<Vec<_>>();
            let ids = network
                .iter()
                .map(|n| select(&networks, n, "network").map(|i| view.networks[i].0))
                .collect::<Result<Vec<_>>>()?;
            Some(GroupAction::Revoke(member(&device)?, ids))
        }
        GroupCommand::Leave => Some(GroupAction::Leave),
    };
    if let Some(action) = action {
        view = ipc::device_group(&socket, action).await?;
    }
    if !reveal {
        view.code = None;
    }
    args.connection.output(&view, || {
        if let Some((code, expires)) = &view.code {
            println!(
                "Pairing code: {}\nExpires at Unix time {expires}",
                code.expose()
            );
        }
        println!("Members ({})", view.members.len());
        for d in &view.members {
            println!(
                "  {}  {}  {}",
                d.name,
                d.id,
                if d.online { "online" } else { "offline" }
            );
        }
        for i in &view.invites {
            println!(
                "{} invitation: {}  {}  nonce={}",
                if i.incoming { "Incoming" } else { "Outgoing" },
                i.device.name,
                i.device.id,
                hex::encode(i.nonce)
            );
            for d in &i.recipients {
                println!("  Trust: {}  {}", d.name, d.id);
            }
        }
        println!("Candidates ({})", view.candidates.len());
        for d in &view.candidates {
            println!("  {}  {}", d.name, d.id);
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn selectors_reject_ambiguity_and_accept_names_and_ids() {
        let rows = vec![
            ("abcd".into(), "work".into()),
            ("abef".into(), "work".into()),
        ];
        assert_eq!(select(&rows, "abc", "endpoint").unwrap(), 0);
        assert_eq!(select(&rows, "abef", "endpoint").unwrap(), 1);
        for s in ["", "work", "ab", "missing", "…"] {
            assert!(select(&rows, s, "endpoint").is_err());
        }
    }
    #[test]
    fn secret_files_are_bounded_and_newlines_are_removed() {
        use std::io::Write;
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(b"key\r\n").unwrap();
        assert_eq!(&*read_secret(f.path(), 8).unwrap(), "key");
        assert!(read_secret(f.path(), 2).is_err());
    }
}
