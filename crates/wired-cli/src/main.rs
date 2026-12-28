//! `wired`: run a node without writing code, or put an existing TCP service on a network.

mod config;

use std::{
    collections::{BTreeSet, HashMap},
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand};
use wired::{AnchorConfig, ExposeOptions, Node, RelayServe, Task};
use wired_core::{admin, backup, state};

use config::{Config, Role};

const PORT: u16 = 7443;
const QAD_PORT: u16 = 7842;

#[derive(Parser)]
#[command(name = "wired", version, about = "Encrypted service-to-service networking")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run an anchor (the root, or a replica) and print the network invite.
    ///
    /// By default it also serves a relay on --port, which needs a public host.
    /// Behind NAT, use --no-relay and add relays other nodes serve.
    Anchor {
        #[arg(long, default_value = "anchor")]
        name: String,
        /// Create a new network. Refused if this state directory already holds one.
        #[arg(long)]
        new: bool,
        #[command(flatten)]
        anchor: AnchorArgs,
        /// Run as a replica of this network (approve it on the root with `wired approve <id>`).
        /// Prefer the environment variable: other local users can see command-line arguments.
        /// Needed only the first time; a replica restarts from its saved state.
        #[arg(long, value_name = "INVITE", env = "WIRED_REPLICA_OF", hide_env_values = true)]
        replica_of: Option<String>,
        #[command(flatten)]
        relay: RelayArgs,
        #[command(flatten)]
        common: Common,
    },
    /// Run a node as a config file says (see contrib/wired.toml).
    Run {
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        /// Create a new network, for an anchor's first start.
        #[arg(long)]
        new: bool,
    },
    /// Join a network as a member.
    Join {
        #[arg(long)]
        name: String,
        /// Network invite. Needed only the first time.
        #[arg(long, env = "WIRED_INVITE", hide_env_values = true)]
        invite: Option<String>,
        #[command(flatten)]
        relay: RelayArgs,
        #[command(flatten)]
        common: Common,
    },
    /// List the network's relays.
    Relays {
        #[command(flatten)]
        local: Local,
    },
    /// Add or remove a relay (on the root).
    Relay {
        #[command(subcommand)]
        cmd: RelayCmd,
    },
    /// Print the network's invite, which adds any number of nodes until it is rotated. With
    /// any of the options below, make a limited one instead (on the root).
    Invite {
        /// How many nodes it can add [default with other options: 1].
        #[arg(long, value_name = "N")]
        uses: Option<u32>,
        /// How long it lasts, like 30m, 24h or 7d [default with other options: 24h].
        #[arg(long, value_name = "TIME", value_parser = parse_duration)]
        expires: Option<Duration>,
        /// Only a node with this name can use it.
        #[arg(long = "for", value_name = "NAME")]
        only: Option<String>,
        /// Tag the nodes it adds. Repeatable.
        #[arg(long = "tag", value_name = "TAG")]
        tags: Vec<String>,
        #[command(flatten)]
        admin: Admin,
    },
    /// List the limited invites that can still be used, or cancel one.
    Invites {
        #[arg(long, value_name = "ID")]
        cancel: Option<String>,
        #[command(flatten)]
        admin: Admin,
    },
    /// Set a node's tags, replacing the ones it has. Allowlists take them as `tag:<tag>`.
    Tag {
        node: String,
        #[arg(required_unless_present = "clear")]
        tags: Vec<String>,
        /// Remove all its tags.
        #[arg(long, conflicts_with = "tags")]
        clear: bool,
        #[command(flatten)]
        admin: Admin,
    },
    /// Remove a node now. Rotates the invite; prints the new one.
    Revoke {
        name: String,
        #[command(flatten)]
        admin: Admin,
    },
    /// Replace the invite (e.g. if it leaked). Existing members are unaffected.
    Rotate {
        #[command(flatten)]
        admin: Admin,
    },
    /// Allow a replica anchor (by node id) to join as an anchor.
    Approve {
        id: String,
        #[command(flatten)]
        admin: Admin,
    },
    /// How the local node is doing: its certificate, anchor, relay, services and peers.
    Status {
        #[command(flatten)]
        local: Local,
    },
    /// Time round trips to a node, and say whether they go direct or through a relay.
    Ping {
        node: String,
        #[arg(short, long, default_value_t = 4)]
        count: u32,
        #[command(flatten)]
        local: Local,
    },
    /// List the network's members.
    Members {
        #[command(flatten)]
        local: Local,
    },
    /// Back up the root anchor to a file. Keep it secret: whoever has it controls the network.
    Backup {
        /// A new file, or `-` for standard output (to encrypt it, say).
        file: PathBuf,
        #[command(flatten)]
        admin: Admin,
    },
    /// Put a root anchor's backup into an unused state directory.
    Restore {
        /// The backup, or `-` for standard input.
        file: PathBuf,
        #[command(flatten)]
        admin: Admin,
    },
}

#[derive(Subcommand)]
enum RelayCmd {
    /// List a relay for the whole network, e.g. `https://robin.exe.xyz`.
    Add {
        url: String,
        #[command(flatten)]
        admin: Admin,
    },
    /// Stop listing a relay.
    Remove {
        url: String,
        #[command(flatten)]
        admin: Admin,
    },
}

#[derive(Args)]
struct AnchorArgs {
    /// UDP port for peers, and TCP port for the relay.
    #[arg(long, default_value_t = PORT)]
    port: u16,
    /// UDP port for the relay's QUIC address discovery (0 disables it).
    #[arg(long, default_value_t = QAD_PORT)]
    qad_port: u16,
    /// Host name or IP others reach this machine at (default: the default route's IP).
    #[arg(long)]
    public_host: Option<String>,
    /// Don't serve a relay (this machine isn't reachable from the internet).
    #[arg(long, conflicts_with = "relay_url")]
    no_relay: bool,
}

/// Serving a relay behind a proxy that terminates TLS (exe.dev, nginx, Caddy).
#[derive(Args)]
struct RelayArgs {
    /// Serve a relay reached at this URL, e.g. `https://robin.exe.xyz`. The proxy
    /// must forward `/relay` (WebSocket) and `/ping` there to --relay-bind.
    #[arg(long, value_name = "URL", requires = "relay_bind")]
    relay_url: Option<String>,
    /// Local address the relay listens on, behind the proxy.
    #[arg(long, value_name = "ADDR", requires = "relay_url")]
    relay_bind: Option<SocketAddr>,
}

impl RelayArgs {
    fn serve(&self) -> Option<RelayServe> {
        Some(RelayServe::BehindProxy { bind: self.relay_bind?, url: self.relay_url.clone()? })
    }
}

/// Talks to a running anchor over its local admin socket.
#[derive(Args)]
struct Admin {
    /// The anchor's state directory (default: $XDG_CONFIG_HOME/wired).
    #[arg(long, env = "WIRED_STATE_DIR")]
    state_dir: Option<PathBuf>,
}

impl Admin {
    fn dir(&self) -> PathBuf {
        self.state_dir.clone().unwrap_or_else(state::default_dir)
    }

    async fn run(&self, command: &str) -> Result<()> {
        print!("{}", admin::request(&self.dir(), command).await?);
        Ok(())
    }
}

/// Talks to whichever node runs with this state directory.
#[derive(Args)]
struct Local {
    /// Which member to ask, when several run with this state directory.
    #[arg(long)]
    name: Option<String>,
    #[command(flatten)]
    admin: Admin,
}

impl Local {
    /// The admin socket of the node: the named member, else the anchor, else the only member.
    async fn socket(&self) -> Result<PathBuf> {
        let dir = self.admin.dir();
        let mut running = admin::running(&dir).await;
        if let Some(name) = &self.name {
            running.retain(|(n, _)| n.as_ref() == Some(name));
            ensure!(!running.is_empty(), "no member {name:?} is running with {}", dir.display());
        }
        ensure!(!running.is_empty(), "no node is running with {} (see --state-dir)", dir.display());
        if running.len() > 1 && running[0].0.is_some() {
            let names: Vec<_> = running.into_iter().filter_map(|(n, _)| n).collect();
            bail!("several nodes are running; pick one with --name: {}", names.join(", "));
        }
        Ok(running.swap_remove(0).1)
    }

    async fn run(&self, command: &str) -> Result<()> {
        print!("{}", admin::request_at(&self.socket().await?, command).await?);
        Ok(())
    }
}

#[derive(Args)]
struct Common {
    /// Serve a local TCP address as a service: `api=127.0.0.1:8080`. Repeatable.
    #[arg(long, value_name = "SERVICE=ADDR")]
    expose: Vec<String>,
    /// Only let these nodes, or nodes with these tags, use an exposed service:
    /// `api=vps,tag:backend`. Repeatable.
    #[arg(long, value_name = "SERVICE=WHO[,WHO]")]
    allow: Vec<String>,
    /// This exposed service speaks HTTP/1.1: tell it who is calling, in the headers Wired-Node,
    /// Wired-Node-Id and Wired-Tags. Repeatable.
    #[arg(long, value_name = "SERVICE")]
    http_identity: Vec<String>,
    /// Listen locally and forward to a remote service: `127.0.0.1:9000=api@laptop`. Repeatable.
    #[arg(long, value_name = "ADDR=SERVICE@NODE")]
    forward: Vec<String>,
    /// Where keys and anchor state live (default: $XDG_CONFIG_HOME/wired).
    #[arg(long, env = "WIRED_STATE_DIR")]
    state_dir: Option<PathBuf>,
}

impl Common {
    fn dir(&self) -> PathBuf {
        self.state_dir.clone().unwrap_or_else(state::default_dir)
    }
}

fn split_pair(s: &str) -> Result<(&str, &str)> {
    let (a, b) = s.split_once('=').with_context(|| format!("{s:?}: expected LEFT=RIGHT"))?;
    ensure!(!a.is_empty() && !b.is_empty(), "{s:?}: expected LEFT=RIGHT");
    Ok((a, b))
}

struct Expose {
    service: String,
    target: String,
    allow: Option<Vec<String>>,
    http_identity: bool,
}

/// What a node offers and reaches.
struct Services {
    expose: Vec<Expose>,
    /// Local address and `service@node`.
    forward: Vec<(String, String)>,
}

impl Common {
    fn services(&self) -> Result<Services> {
        let mut allow: HashMap<&str, Vec<String>> = HashMap::new();
        for a in &self.allow {
            let (service, names) = split_pair(a)?;
            allow.entry(service).or_default().extend(names.split(',').filter(|n| !n.is_empty()).map(Into::into));
        }
        let mut identity: BTreeSet<&str> = self.http_identity.iter().map(String::as_str).collect();
        let mut expose = Vec::new();
        for e in &self.expose {
            let (service, target) = split_pair(e)?;
            expose.push(Expose {
                service: service.into(),
                target: target.into(),
                allow: allow.remove(service),
                http_identity: identity.remove(service),
            });
        }
        if let Some(service) = allow.keys().next() {
            bail!("--allow given for {service:?}, which is not exposed");
        }
        if let Some(service) = identity.first() {
            bail!("--http-identity given for {service:?}, which is not exposed");
        }
        let forward = self.forward.iter().map(|f| split_pair(f).map(|(a, t)| (a.into(), t.into())));
        Ok(Services { expose, forward: forward.collect::<Result<_>>()? })
    }
}

/// `90s`, `30m`, `24h` or `7d`.
fn parse_duration(s: &str) -> Result<Duration, String> {
    let want = || format!("{s:?}: expected a time like 30m, 24h or 7d");
    let unit = match s.chars().last() {
        Some('s') => 1,
        Some('m') => 60,
        Some('h') => 60 * 60,
        Some('d') => 24 * 60 * 60,
        _ => return Err(want()),
    };
    let n: u64 = s[..s.len() - 1].parse().map_err(|_| want())?;
    n.checked_mul(unit).filter(|n| *n > 0).map(Duration::from_secs).ok_or_else(want)
}

fn parse_invite(invite: Option<String>) -> Result<Option<wired::Invite>> {
    invite.filter(|i| !i.trim().is_empty()).map(|i| i.parse()).transpose()
}

/// Losing the state directory must not silently turn into a second, empty network.
fn check_new(dir: &Path, new: bool, replica: bool) -> Result<()> {
    let exists = state::anchor_path(dir).exists();
    let dir = dir.display();
    if new {
        ensure!(!replica, "--new makes a network of its own; leave it out for a replica");
        ensure!(!exists, "{dir} already holds a network; leave out --new to run it");
    } else if !exists && !replica {
        bail!(
            "{dir} holds no network. To create one, add --new. If there should be one, \
             put its backup back with `wired restore` or check --state-dir"
        );
    }
    Ok(())
}

fn anchor_builder(
    name: String,
    args: AnchorArgs,
    relay: &RelayArgs,
    replica_of: Option<wired::Invite>,
) -> wired::Builder {
    let any = |p| SocketAddr::from(([0, 0, 0, 0], p));
    let cfg = AnchorConfig { bind: any(args.port), public_host: args.public_host.clone(), replica_of };
    let serve = match (relay.serve(), args.no_relay) {
        (Some(s), _) => Some(s),
        (None, true) => None,
        (None, false) => Some(RelayServe::Public {
            bind: any(args.port),
            qad_bind: (args.qad_port != 0).then(|| any(args.qad_port)),
            public_host: args.public_host,
        }),
    };
    let builder = Node::builder(name).anchor(cfg);
    match serve {
        Some(s) => builder.relay(s),
        None => builder,
    }
}

fn member_builder(name: String, invite: Option<wired::Invite>, relay: &RelayArgs) -> wired::Builder {
    let mut builder = Node::builder(name);
    if let Some(i) = invite {
        builder = builder.invite(i);
    }
    match relay.serve() {
        Some(s) => builder.relay(s),
        None => builder,
    }
}

/// Resolves on Ctrl-C, or SIGTERM (what service managers send).
async fn stop_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            r = tokio::signal::ctrl_c() => r?,
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

async fn run(builder: wired::Builder, dir: PathBuf, services: Services) -> Result<()> {
    let stop = stop_signal();
    tokio::pin!(stop);
    let node = tokio::select! {
        node = builder.state_dir(dir).spawn() => node?,
        r = &mut stop => return r,
    };
    let served = serve(&node, services, stop).await;
    node.close().await;
    served
}

async fn serve(node: &Node, services: Services, stop: impl Future<Output = Result<()>>) -> Result<()> {
    eprintln!("wired: {} is up (id {})", node.name(), node.id());
    if let Some((url, local)) = node.served_relay() {
        eprintln!("wired: serving a relay at {url} (listening on {local})");
    }
    if node.relays().is_empty() {
        eprintln!("wired: no relays yet; add one on the root with `wired relay add <url>`");
    }
    if node.is_root() {
        eprintln!("wired: invite (treat it like a password; `wired invite --uses 1` makes a safer one):");
        println!("{}", node.invite());
    } else if node.is_anchor() {
        eprintln!("wired: replica; if not yet approved, run on the root: wired approve {}", node.id());
    }

    let mut tasks: Vec<Task> = Vec::new();
    for Expose { service, target, allow, http_identity } in services.expose {
        let who = allow.as_ref().map_or("all members".to_string(), |a| a.join(", "));
        tasks.push(node.expose_with(&service, &target, ExposeOptions { allow, http_identity })?);
        eprintln!("wired: exposing {target} as {service}@{} to {who}", node.name());
    }
    for (addr, target) in services.forward {
        let t = node.forward(&addr, &target).await?;
        eprintln!("wired: forwarding {} -> {target}", t.local_addr().expect("forward has an address"));
        tasks.push(t);
    }
    stop.await?;
    eprintln!("wired: shutting down");
    Ok(())
}

async fn run_config(path: &Path, new: bool) -> Result<()> {
    let config = Config::load(path)?;
    let env = std::env::var_os("WIRED_STATE_DIR").filter(|d| !d.is_empty()).map(PathBuf::from);
    let dir = config.state_dir.clone().or(env).unwrap_or_else(state::default_dir);
    let (name, invite, relay) = (config.name.clone(), parse_invite(config.invite()?)?, config.relay());
    let builder = match config.role {
        Role::Member => {
            ensure!(!new, "--new is for an anchor, and {} sets up a member", path.display());
            member_builder(name, invite, &relay)
        }
        role => {
            ensure!(role == Role::Replica || invite.is_none(), "an invite makes an anchor a replica: use that role");
            ensure!(
                role != Role::Replica || invite.is_some() || state::anchor_path(&dir).exists(),
                "a replica needs an invite the first time, and {} holds no saved state",
                dir.display()
            );
            check_new(&dir, new, role == Role::Replica)?;
            anchor_builder(name, config.anchor(), &relay, invite)
        }
    };
    run(builder, dir, config.services()).await
}

fn write_backup(dir: &Path, file: &Path) -> Result<()> {
    let data = backup::create(dir)?;
    if file == Path::new("-") {
        return Ok(std::io::stdout().write_all(&data)?);
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(file).with_context(|| format!("create {}", file.display()))?;
    f.write_all(&data)?;
    f.sync_all()?;
    eprintln!("wired: wrote {}. It holds the network's root key: keep it secret, and off this machine", file.display());
    Ok(())
}

fn restore_backup(dir: &Path, file: &Path) -> Result<()> {
    let data = if file == Path::new("-") {
        let mut b = Vec::new();
        std::io::stdin().read_to_end(&mut b)?;
        b
    } else {
        std::fs::read(file).with_context(|| format!("read {}", file.display()))?
    };
    let name = backup::restore(dir, &data)?;
    eprintln!("wired: restored. Make sure the old root is stopped for good, then run: wired anchor --name {name}");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "wired_core=info,warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    match Cli::parse().cmd {
        Cmd::Anchor { name, new, anchor, replica_of, relay, common } => {
            let (dir, services) = (common.dir(), common.services()?);
            let replica_of = parse_invite(replica_of)?;
            check_new(&dir, new, replica_of.is_some())?;
            run(anchor_builder(name, anchor, &relay, replica_of), dir, services).await
        }
        Cmd::Run { config, new } => run_config(&config, new).await,
        Cmd::Join { name, invite, relay, common } => {
            let services = common.services()?;
            run(member_builder(name, parse_invite(invite)?, &relay), common.dir(), services).await
        }
        Cmd::Relays { local } => local.run("relays").await,
        Cmd::Relay { cmd: RelayCmd::Add { url, admin } } => admin.run(&format!("relay add {url}")).await,
        Cmd::Relay { cmd: RelayCmd::Remove { url, admin } } => admin.run(&format!("relay remove {url}")).await,
        Cmd::Invite { uses, expires, only, tags, admin }
            if uses.is_some() || expires.is_some() || only.is_some() || !tags.is_empty() =>
        {
            let mut command = "invite new".to_string();
            let mut option = |k: &str, v: &str| -> Result<()> {
                ensure!(!v.is_empty() && !v.contains(char::is_whitespace), "invalid {k} {v:?}");
                command += &format!(" {k}={v}");
                Ok(())
            };
            if let Some(n) = uses {
                option("uses", &n.to_string())?;
            }
            if let Some(d) = expires {
                option("expires", &d.as_secs().to_string())?;
            }
            if let Some(n) = &only {
                option("name", n)?;
            }
            for t in &tags {
                option("tag", t)?;
            }
            admin.run(&command).await
        }
        Cmd::Invite { admin, .. } => match admin::request(&admin.dir(), "invite").await {
            Ok(out) => {
                print!("{out}");
                Ok(())
            }
            // Not running: fall back to the last invite it saved.
            Err(_) => {
                println!("{}", state::load_invite(&admin.dir())?.trim());
                Ok(())
            }
        },
        Cmd::Revoke { name, admin } => admin.run(&format!("revoke {name}")).await,
        Cmd::Rotate { admin } => admin.run("rotate").await,
        Cmd::Approve { id, admin } => admin.run(&format!("approve {id}")).await,
        Cmd::Invites { cancel: Some(id), admin } => admin.run(&format!("invites cancel {id}")).await,
        Cmd::Invites { cancel: None, admin } => admin.run("invites").await,
        Cmd::Tag { node, tags, admin, .. } => admin.run(format!("tag {node} {}", tags.join(" ")).trim()).await,
        Cmd::Members { local } => local.run("members").await,
        Cmd::Status { local } => local.run("status").await,
        Cmd::Ping { node, count, local } => {
            let socket = local.socket().await?;
            for i in 0..count {
                if i > 0 {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                print!("{node}: {}", admin::request_at(&socket, &format!("ping {node}")).await?);
            }
            Ok(())
        }
        Cmd::Backup { file, admin } => write_backup(&admin.dir(), &file),
        Cmd::Restore { file, admin } => restore_backup(&admin.dir(), &file),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("7d").unwrap(), Duration::from_secs(7 * 86400));
        for bad in ["", "7", "d", "0h", "-1h", "1y", "99999999999999999999d", "1é"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_new_network_has_to_be_asked_for() {
        let dir = std::env::temp_dir().join(format!("wired-cli-{}", std::process::id()));
        assert!(check_new(&dir, false, false).is_err());
        assert!(check_new(&dir, true, false).is_ok());
        assert!(check_new(&dir, false, true).is_ok());
        std::fs::create_dir_all(dir.join("anchor")).unwrap();
        std::fs::write(state::anchor_path(&dir), b"").unwrap();
        assert!(check_new(&dir, false, false).is_ok());
        assert!(check_new(&dir, true, false).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The bindings refuse one without the other; silently dropping `--relay-bind` would leave a
    /// member without its relay, or have an anchor serve a public one instead.
    #[test]
    fn relay_bind_needs_relay_url() {
        for cmd in [&["wired", "join", "--name", "a", "--invite", "x"][..], &["wired", "anchor"]] {
            let args = cmd.iter().chain(&["--relay-bind", "127.0.0.1:8790"]);
            assert!(Cli::try_parse_from(args).is_err(), "{cmd:?} accepted --relay-bind without --relay-url");
        }
        let args = ["wired", "anchor", "--relay-url", "https://a.example", "--relay-bind", "127.0.0.1:8790"];
        assert!(Cli::try_parse_from(args).is_ok());
    }
}
