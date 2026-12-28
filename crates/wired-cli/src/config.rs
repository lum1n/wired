//! `wired run --config`: what `wired anchor` and `wired join` take as flags, in a file.

use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::{AnchorArgs, Expose, RelayArgs, Services};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub name: String,
    #[serde(default)]
    pub role: Role,
    pub state_dir: Option<PathBuf>,
    /// The invite, or a file holding it. Needed only the first time.
    invite: Option<String>,
    invite_file: Option<PathBuf>,
    #[serde(default)]
    anchor: Anchor,
    relay: Option<Relay>,
    #[serde(default)]
    expose: BTreeMap<String, Service>,
    /// Local address to `service@node`.
    #[serde(default)]
    forward: BTreeMap<String, String>,
}

#[derive(Deserialize, Default, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    #[default]
    Member,
    Anchor,
    /// An anchor for the network `invite` is for.
    Replica,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Anchor {
    port: u16,
    qad_port: u16,
    public_host: Option<String>,
    /// Whether to serve a public relay (when there is no `[relay]`).
    public_relay: bool,
}

impl Default for Anchor {
    fn default() -> Self {
        Self { port: crate::PORT, qad_port: crate::QAD_PORT, public_host: None, public_relay: true }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Relay {
    url: String,
    bind: SocketAddr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Service {
    target: String,
    allow: Option<Vec<String>>,
    #[serde(default)]
    http_identity: bool,
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parse {}", path.display()))
    }

    pub fn invite(&self) -> Result<Option<String>> {
        match (&self.invite, &self.invite_file) {
            (Some(_), Some(_)) => bail!("give either invite or invite_file"),
            (Some(i), None) => Ok(Some(i.clone())),
            (None, Some(f)) => {
                Ok(Some(std::fs::read_to_string(f).with_context(|| format!("read invite_file {}", f.display()))?))
            }
            (None, None) => Ok(None),
        }
    }

    pub fn anchor(&self) -> AnchorArgs {
        AnchorArgs {
            port: self.anchor.port,
            qad_port: self.anchor.qad_port,
            public_host: self.anchor.public_host.clone(),
            no_relay: !self.anchor.public_relay,
        }
    }

    pub fn relay(&self) -> RelayArgs {
        RelayArgs {
            relay_url: self.relay.as_ref().map(|r| r.url.clone()),
            relay_bind: self.relay.as_ref().map(|r| r.bind),
        }
    }

    pub fn services(self) -> Services {
        let expose = self.expose.into_iter().map(|(service, s)| Expose {
            service,
            target: s.target,
            allow: s.allow,
            http_identity: s.http_identity,
        });
        Services { expose: expose.collect(), forward: self.forward.into_iter().collect() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_example_parses() {
        let c: Config = toml::from_str(include_str!("../../../contrib/wired.toml")).unwrap();
        assert_eq!((c.name.as_str(), c.role), ("laptop", Role::Member));
        let s = c.services();
        assert_eq!(s.expose[0].allow.as_deref(), Some(&["vps".to_string(), "tag:backend".to_string()][..]));
        assert!(s.expose[0].http_identity);
        assert_eq!(s.forward, [("127.0.0.1:5432".to_string(), "postgres@vps".to_string())]);
    }

    /// A misspelt `allow` must not leave a service open to everyone.
    #[test]
    fn unknown_keys_are_refused() {
        assert!(toml::from_str::<Config>("name = 'a'\n[expose.api]\ntarget = 'x'\nalow = ['b']").is_err());
    }
}
