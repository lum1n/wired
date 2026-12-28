//! Local admin socket for a running node (`wired status`, `revoke`, ...).
//!
//! The socket lives in a directory of mode 0700 in the node's state directory and is
//! itself mode 0600, so only the user running the node can use it. Protocol: one
//! command line in; `ok` plus output, or `error: <message>`, back.

use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    task::JoinHandle,
};

use crate::{
    cert,
    invite::InviteOptions,
    node::{Node, PathKind},
    state,
};

pub(crate) fn spawn(node: Node, path: PathBuf) -> Result<JoinHandle<()>> {
    if let Some(dir) = path.parent() {
        state::create_private_dir(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    // A stale socket from a previous run would make bind fail.
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).with_context(|| format!("bind {}", path.display()))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let node = node.clone();
            tokio::spawn(async move {
                let _ = handle(&node, sock).await;
            });
        }
    }))
}

async fn handle(node: &Node, sock: UnixStream) -> Result<()> {
    let (r, mut w) = sock.into_split();
    let mut line = String::new();
    BufReader::new(r.take(4096)).read_line(&mut line).await?;
    let out = match dispatch(node, line.trim()).await {
        Ok(s) => format!("ok\n{s}"),
        Err(e) => format!("error: {e:#}\n"),
    };
    w.write_all(out.as_bytes()).await?;
    w.shutdown().await?;
    Ok(())
}

async fn dispatch(node: &Node, line: &str) -> Result<String> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    Ok(match parts.as_slice() {
        ["invite"] => format!("{}\n", node.invite()),
        ["rotate"] => format!("{}\n", node.rotate_invite()?),
        ["revoke", name] => format!("{}\n", node.revoke(name)?),
        ["approve", id] => {
            node.approve_anchor(id.parse().context("not a node id")?)?;
            "approved\n".into()
        }
        ["relays"] => node
            .relays()
            .iter()
            .map(|r| format!("{}\t{}\n", r.url, if r.pin.is_some() { "pinned" } else { "ca" }))
            .collect(),
        ["relay", "add", url] => {
            node.add_relay(url)?;
            "added\n".into()
        }
        ["relay", "remove", url] => {
            node.remove_relay(url)?;
            "removed\n".into()
        }
        ["status"] => status(node),
        ["ping", name] => {
            let p = node.ping(name).await?;
            format!("{:.1} ms\t{}\n", p.rtt.as_secs_f64() * 1000.0, path(p.path))
        }
        ["invite", "new", options @ ..] => format!("{}\n", node.create_invite(invite_options(options)?)?),
        ["invites"] => node
            .invites()
            .iter()
            .map(|i| {
                let left = Duration::from_secs(i.expires.saturating_sub(cert::now_unix()));
                format!(
                    "{}\t{} left\texpires in {}\t{}\t{}\n",
                    i.id,
                    i.uses,
                    human(left),
                    i.name.as_deref().unwrap_or("any name"),
                    i.tags.join(",")
                )
            })
            .collect(),
        ["invites", "cancel", id] => {
            node.cancel_invite(id)?;
            "cancelled\n".into()
        }
        ["tag", name, tags @ ..] => {
            node.set_tags(name, tags.iter().copied())?;
            "tagged\n".into()
        }
        ["members"] => node
            .members()
            .iter()
            .map(|m| {
                let role = if m.anchor { "anchor" } else { "member" };
                format!("{}\t{}\t{role}\t{}\n", m.name, m.id, m.tags.join(","))
            })
            .collect(),
        _ => bail!(
            "unknown command {line:?}; try status, ping <node>, members, relays, invite, invite new, invites, invites cancel <id>, rotate, \
             revoke <name>, tag <node> [<tag>...], approve <id>, relay add|remove <url>"
        ),
    })
}

fn path(path: Option<PathKind>) -> &'static str {
    match path {
        Some(PathKind::Direct) => "direct",
        Some(PathKind::Relay) => "relay",
        None => "connecting",
    }
}

fn status(node: &Node) -> String {
    let s = node.status();
    let role = match (node.is_root(), node.is_anchor()) {
        (true, _) => "root anchor",
        (_, true) => "replica anchor",
        _ => "member",
    };
    let mut out = format!("node: {} ({role}), id {}\n", node.name(), node.id());
    out += &match s.cert_expires.map(|e| e.saturating_sub(cert::now_unix())) {
        None => "certificate: none yet\n".to_string(),
        Some(0) => "certificate: EXPIRED\n".to_string(),
        Some(left) => format!("certificate: valid for {}\n", human(Duration::from_secs(left))),
    };
    if !node.is_root() {
        out += &match s.anchor {
            Some(a) => format!("anchor: in session with {a}\n"),
            None => "anchor: NOT connected, retrying\n".to_string(),
        };
    }
    if s.relays.is_empty() {
        out += "home relay: none (no relay listed, or none answered yet)\n";
    }
    for r in &s.relays {
        out += &match (&r.error, r.connected) {
            (_, true) => format!("home relay: {} connected\n", r.url),
            (Some(e), false) => format!("home relay: {} NOT connected: {e}\n", r.url),
            (None, false) => format!("home relay: {} not connected yet\n", r.url),
        };
    }
    if !s.services.is_empty() {
        out += &format!("services: {}\n", s.services.join(", "));
    }
    for p in &s.peers {
        out += &format!("peer: {} {}\n", p.name, path(p.path));
    }
    out
}

/// The two largest units, like `2d 3h`.
pub fn human(d: Duration) -> String {
    let s = d.as_secs();
    let parts = [(s / 86400, "d"), (s / 3600 % 24, "h"), (s / 60 % 60, "m"), (s % 60, "s")];
    let Some(first) = parts.iter().position(|(n, _)| *n > 0) else { return "0s".into() };
    let shown = parts[first..].iter().take(2).filter(|(n, _)| *n > 0);
    shown.map(|(n, unit)| format!("{n}{unit}")).collect::<Vec<_>>().join(" ")
}

/// Options as `uses=1 expires=3600 name=laptop tag=backend`, in any order.
fn invite_options(options: &[&str]) -> Result<InviteOptions> {
    let mut o = InviteOptions::default();
    for opt in options {
        match opt.split_once('=') {
            Some(("uses", n)) => o.uses = n.parse().context("uses is not a number")?,
            Some(("expires", secs)) => {
                o.expires_in = Duration::from_secs(secs.parse().context("expires is not a number of seconds")?)
            }
            Some(("name", n)) => o.name = Some(n.to_string()),
            Some(("tag", t)) => {
                o.tags.insert(t.to_string());
            }
            _ => bail!("unknown invite option {opt:?}"),
        }
    }
    Ok(o)
}

/// Sends `command` to the anchor running with state directory `dir`.
pub async fn request(dir: &Path, command: &str) -> Result<String> {
    request_at(&state::admin_socket(dir), command).await
}

/// The admin sockets of the nodes running with state directory `dir`, by node name; the
/// anchor's name is `None`.
pub async fn running(dir: &Path) -> Vec<(Option<String>, PathBuf)> {
    let mut found = vec![(None, state::admin_socket(dir))];
    for entry in std::fs::read_dir(state::member_sockets(dir)).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "sock") {
            found.push((path.file_stem().map(|n| n.to_string_lossy().into_owned()), path));
        }
    }
    // A node that is gone leaves its socket behind.
    let mut live = Vec::new();
    for (name, path) in found {
        if UnixStream::connect(&path).await.is_ok() {
            live.push((name, path));
        }
    }
    live
}

/// Sends `command` to the node whose admin socket is at `path`.
pub async fn request_at(path: &Path, command: &str) -> Result<String> {
    let mut sock =
        UnixStream::connect(path).await.with_context(|| format!("connect to {} (is it running?)", path.display()))?;
    sock.write_all(format!("{command}\n").as_bytes()).await?;
    sock.shutdown().await?;
    let mut out = String::new();
    sock.read_to_string(&mut out).await?;
    match out.strip_prefix("ok\n") {
        Some(rest) => Ok(rest.to_string()),
        None => bail!("{}", out.trim().trim_start_matches("error: ")),
    }
}
