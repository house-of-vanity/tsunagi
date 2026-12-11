use super::admin_cli::{Connection, Result, read_secret, select};
use clap::{Args, Subcommand, ValueEnum};
use std::path::PathBuf;
use tsunagi::{ai::EndpointBadge, ipc};
use tsunagi_ai::{Command, EndpointRow, Snapshot, codex_cli::CliKind};

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub(super) enum Provider {
    #[default]
    Http,
    Codex,
    Claude,
}
impl Provider {
    pub fn cli(self) -> Result<CliKind> {
        match self {
            Self::Codex => Ok(CliKind::Codex),
            Self::Claude => Ok(CliKind::Claude),
            Self::Http => Err("Choose codex or claude for a CLI worker".into()),
        }
    }
}
#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  tsng ai add Local --url http://127.0.0.1:8080/v1\n  tsng ai api enable Local\n  tsng ai models Local --refresh\n  tsng ai share Local --network lab\n  tsng ai add Claude --provider claude\n  tsng ai workers\nCredentials are optional. Use --key-file or --key-env, never a secret on the command line.\nAPI activation is local to this machine; mesh sharing is a separate operation."
)]
pub(super) struct AiArgs {
    #[command(flatten)]
    connection: Connection,
    /// Serving device name, id or unique prefix (default for add: this device).
    #[arg(long, global = true)]
    device: Option<String>,
    #[command(subcommand)]
    action: Option<Action>,
}
#[derive(Debug, Args, Default)]
struct Credential {
    /// File containing the upstream API key. Omit for a keyless server.
    #[arg(long, conflicts_with_all=["key_env","clear_key"])]
    key_file: Option<PathBuf>,
    /// Name of the environment variable holding the upstream API key.
    #[arg(long, conflicts_with_all=["key_file","clear_key"])]
    key_env: Option<String>,
    /// Remove the stored upstream API key.
    #[arg(long)]
    clear_key: bool,
}
impl Credential {
    fn read(&self) -> Result<Option<String>> {
        if self.clear_key {
            return Ok(Some(String::new()));
        }
        if let Some(path) = &self.key_file {
            return Ok(Some(read_secret(path, 8192)?.to_string()));
        }
        if let Some(name) = &self.key_env {
            let key = std::env::var(name).map_err(|_| {
                format!("Credential environment variable {name} is missing or not UTF-8")
            })?;
            if key.len() > 8192 {
                return Err("Credential exceeds the size limit".into());
            }
            return Ok(Some(key));
        }
        Ok(None)
    }
}
#[derive(Debug, Subcommand)]
enum Action {
    /// List owned and shared endpoints in the active profile.
    List,
    /// Show endpoint details, models and its local API URL.
    Show { endpoint: String },
    /// Create an HTTP or locally installed CLI provider in the active profile.
    Add {
        name: String,
        #[arg(long, value_enum, default_value = "http")]
        provider: Provider,
        #[arg(long, conflicts_with = "executable")]
        url: Option<String>,
        /// Local executable, or a discovered installation path on --device.
        #[arg(long)]
        executable: Option<String>,
        #[command(flatten)]
        credential: Credential,
    },
    /// Edit an owned endpoint without changing its id or API path.
    Edit {
        endpoint: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[command(flatten)]
        credential: Credential,
    },
    /// Delete an owned endpoint.
    Remove { endpoint: String },
    /// List models, optionally refreshing them from the provider (no chat).
    Models {
        endpoint: String,
        #[arg(long)]
        refresh: bool,
    },
    /// Publish this endpoint to a configured mesh network.
    Share {
        endpoint: String,
        #[arg(long)]
        network: String,
    },
    /// Stop publishing this endpoint to a mesh network.
    Unshare {
        endpoint: String,
        #[arg(long)]
        network: String,
    },
    /// Manage OpenAI-compatible API routes on this machine.
    Api {
        #[command(subcommand)]
        action: ApiAction,
    },
    /// Discover a paired device's installed Codex or Claude CLI.
    Scan {
        #[arg(long, value_enum, default_value = "codex")]
        provider: Provider,
    },
    /// Check a CLI endpoint's installation and login.
    Check { endpoint: String },
    /// Serve CLI discovery/restart jobs as this OS user, without a GUI. Run as a user service.
    Workers,
}
#[derive(Debug, Subcommand)]
enum ApiAction {
    /// Show active local routes and the combined catalog URL.
    List,
    /// Start the local listener and expose this endpoint (including remote providers).
    Enable { endpoint: String },
    /// Revoke this route; stop the listener when no routes remain active.
    Disable { endpoint: String },
}
async fn rpc(
    socket: &std::path::Path,
    command: Command,
    expected: Option<&str>,
) -> Result<Snapshot> {
    let command = if let Some(expected) = expected {
        Command::ForProfile {
            expected: expected.into(),
            command: Box::new(command),
        }
    } else {
        command
    };
    let raw = ipc::ai(socket, "profile", serde_json::to_string(&command)?).await?;
    let mut snapshot: Snapshot = serde_json::from_str(&raw)?;
    snapshot.workspace_key = None;
    Ok(snapshot)
}
fn endpoint<'a>(
    view: &'a Snapshot,
    selected: &str,
    device: Option<&str>,
    owned: bool,
) -> Result<&'a EndpointRow> {
    let mut rows: Vec<_> = view.mine.iter().collect();
    if !owned {
        for row in &view.rows {
            if !rows.iter().any(|r| r.peer == row.peer && r.id == row.id) {
                rows.push(row);
            }
        }
    }
    rows.retain(|r| device.is_none_or(|d| d == r.peer));
    let keys = rows
        .iter()
        .map(|r| (r.id.clone(), r.name.clone()))
        .collect::<Vec<_>>();
    select(&keys, selected, "endpoint (use --device when ambiguous)").map(|i| rows[i])
}
fn owner(row: &EndpointRow, command: Command) -> Command {
    Command::OnDevice {
        peer: row.peer.clone(),
        command: Box::new(command),
    }
}
pub(super) async fn run(args: AiArgs) -> Result<()> {
    let socket = args.connection.socket()?;
    if matches!(args.action, Some(Action::Workers)) {
        if args.device.is_some() {
            return Err(
                "Workers run as the local OS user; run this command on the serving machine.".into(),
            );
        }
        return super::ai_workers::serve(&socket).await;
    }
    let mut view = rpc(&socket, Command::List, None).await?;
    let device = if let Some(name) = &args.device {
        let mut devices = view.devices.clone();
        if !devices.iter().any(|(id, _)| id == &view.device) {
            devices.push((view.device.clone(), "local".into()));
        }
        if name == "local" {
            Some(view.device.clone())
        } else {
            Some(devices[select(&devices, name, "device")?].0.clone())
        }
    } else {
        None
    };
    let action = args.action.unwrap_or(Action::List);
    let enabling = !matches!(
        &action,
        Action::Unshare { .. }
            | Action::Api {
                action: ApiAction::Disable { .. }
            }
    );
    let mut worker = super::ai_workers::PendingWorker::default();
    let mut chosen = None;
    let command = match action {
        Action::List
        | Action::Api {
            action: ApiAction::List,
        } => None,
        Action::Show { endpoint: selected } => {
            chosen = Some(endpoint(&view, &selected, device.as_deref(), false)?.clone());
            None
        }
        Action::Add {
            name,
            provider,
            url,
            executable,
            credential,
        } => {
            let peer = device.clone().unwrap_or_else(|| view.device.clone());
            let codex = !matches!(provider, Provider::Http);
            let cli = if codex {
                provider.cli()?
            } else {
                CliKind::default()
            };
            let mut key = credential.read()?;
            let mut selection = None;
            let mut address = if codex {
                if url.is_some() || key.is_some() {
                    return Err(
                        "CLI endpoints use their own login; omit --url and credential flags".into(),
                    );
                }
                executable.unwrap_or_default()
            } else {
                if executable.is_some() {
                    return Err("--executable requires --provider codex or claude".into());
                }
                url.ok_or("HTTP endpoints require --url, for example http://127.0.0.1:8080/v1")?
            };
            if codex && peer == view.device {
                let path = tsunagi_ai::cli_discovery::resolve(&address, cli).await?;
                selection = Some(path.display().to_string());
                let registration = super::ai_workers::launch(path, cli, &mut worker).await?;
                address = registration.0;
                key = Some(registration.1);
            }
            let save = Command::Save {
                id: None,
                name,
                codex,
                cli,
                selection,
                address,
                key,
            };
            Some(if peer == view.device {
                save
            } else {
                Command::OnDevice {
                    peer,
                    command: Box::new(save),
                }
            })
        }
        Action::Edit {
            endpoint: selected,
            name,
            url,
            credential,
        } => {
            let row = endpoint(&view, &selected, device.as_deref(), true)?;
            if row.badge == EndpointBadge::Local && url.is_some() {
                return Err("--url edits HTTP endpoints; recreate a CLI endpoint to change its installation".into());
            }
            let key = credential.read()?;
            if row.badge == EndpointBadge::Local && key.is_some() {
                return Err("CLI endpoints use their installed CLI login".into());
            }
            Some(owner(
                row,
                Command::Save {
                    id: Some(row.id.clone()),
                    name: name.unwrap_or_else(|| row.name.clone()),
                    codex: row.badge == EndpointBadge::Local,
                    cli: row.cli,
                    selection: None,
                    address: if row.badge == EndpointBadge::Local {
                        String::new()
                    } else {
                        url.or_else(|| row.address.clone())
                            .ok_or("Endpoint address unavailable")?
                    },
                    key,
                },
            ))
        }
        Action::Remove { endpoint: selected } => {
            let row = endpoint(&view, &selected, device.as_deref(), true)?;
            Some(owner(row, Command::Delete { id: row.id.clone() }))
        }
        Action::Models {
            endpoint: selected,
            refresh,
        } => {
            let row = endpoint(&view, &selected, device.as_deref(), false)?;
            chosen = Some(row.clone());
            refresh.then(|| Command::Models {
                peer: row.peer.clone(),
                endpoint: row.id.clone(),
            })
        }
        Action::Check { endpoint: selected } => {
            let row = endpoint(&view, &selected, device.as_deref(), true)?;
            Some(owner(row, Command::CodexStatus { id: row.id.clone() }))
        }
        Action::Share {
            endpoint: selected,
            network,
        }
        | Action::Unshare {
            endpoint: selected,
            network,
        } => {
            let row = endpoint(&view, &selected, device.as_deref(), true)?;
            let networks = view
                .networks
                .iter()
                .map(|(id, name)| (id.to_string(), name.clone()))
                .collect::<Vec<_>>();
            let network = view.networks[select(&networks, &network, "network")?].0;
            Some(owner(
                row,
                Command::Share {
                    id: row.id.clone(),
                    network,
                    enabled: enabling,
                },
            ))
        }
        Action::Api {
            action: ApiAction::Enable { endpoint: selected },
        }
        | Action::Api {
            action: ApiAction::Disable { endpoint: selected },
        } => {
            let row = endpoint(&view, &selected, device.as_deref(), false)?;
            Some(Command::Api {
                peer: row.peer.clone(),
                endpoint: row.id.clone(),
                enabled: enabling,
            })
        }
        Action::Scan { provider } => {
            let peer = device.clone().unwrap_or_else(|| view.device.clone());
            let kind = provider.cli()?;
            if peer == view.device {
                view.installations = tsunagi_ai::cli_discovery::scan(String::new(), false, kind)
                    .await?
                    .installs
                    .into_iter()
                    .map(|i| (i.path.display().to_string(), i.status))
                    .collect();
                None
            } else {
                Some(Command::OnDevice {
                    peer,
                    command: Box::new(match kind {
                        CliKind::Codex => Command::ScanCodex,
                        CliKind::Claude => Command::ScanClaude,
                    }),
                })
            }
        }
        Action::Workers => return Err("Unexpected worker action".into()),
    };
    if let Some(command) = command {
        view = rpc(&socket, command, Some(&view.profile)).await?;
        worker.keep();
    }
    if let Some(selected) = chosen {
        let row = view
            .mine
            .iter()
            .chain(&view.rows)
            .find(|r| r.peer == selected.peer && r.id == selected.id)
            .unwrap_or(&selected);
        return args.connection.output(row, || print_row(row));
    }
    args.connection.output(&view, || {
        println!("Profile: {}", view.profile);
        for row in view
            .mine
            .iter()
            .chain(
                view.rows
                    .iter()
                    .filter(|r| !view.mine.iter().any(|m| m.peer == r.peer && m.id == r.id)),
            )
            .filter(|r| device.as_ref().is_none_or(|d| *d == r.peer))
        {
            print_row(row);
        }
        for (path, status) in &view.installations {
            println!("{path}  {status:?}");
        }
        if let Some(url) = &view.local_api {
            println!("Combined API: {url}");
        }
        if let Some(error) = &view.api_error {
            eprintln!("Local API: {error}");
        }
    })
}
fn print_row(row: &EndpointRow) {
    println!(
        "{}  {}  {}  {}",
        row.name,
        row.id,
        row.peer_name,
        if row.online { "online" } else { "offline" }
    );
    if let Some(address) = &row.address {
        println!("  Upstream: {address}");
    }
    if let Some(url) = &row.api_url {
        println!("  API: {url}");
    }
    for model in &row.models {
        println!("  {}  {}  {}", model.id, model.kind, model.test.status);
    }
    for network in &row.publications {
        println!("  Shared: {network}");
    }
    if let Some(status) = &row.codex_status {
        println!("  CLI: {status:?}");
    }
}
