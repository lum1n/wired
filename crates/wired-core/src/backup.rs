//! One-file backups of a root anchor: its key and its state. Whoever has one controls the network.

use std::{fs, path::Path};

use anyhow::{Context, Result, bail, ensure};
use iroh::SecretKey;
use serde::{Deserialize, Serialize};

use crate::{node::valid_name, state};

const FORMAT: &[u8] = b"wired-backup/1\n";

#[derive(Serialize, Deserialize)]
struct Backup {
    name: String,
    key: [u8; 32],
    /// The anchor state file as it is, which names its own format.
    state: Vec<u8>,
}

/// Backs up the root anchor whose state directory is `dir`. It may be running: its state
/// file is only ever replaced whole.
pub fn create(dir: &Path) -> Result<Vec<u8>> {
    let disk = state::load_anchor(dir)?.with_context(|| format!("no anchor has run in {}", dir.display()))?;
    // Read after parsing it once; a newer state in between is just as good.
    let state = fs::read(state::anchor_path(dir))?;
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_none_or(|e| e != "key") {
            continue;
        }
        let Ok(key) = <[u8; 32]>::try_from(fs::read(&path)?) else { continue };
        if *SecretKey::from_bytes(&key).public().as_bytes() == disk.root {
            let name = path.file_stem().context("key file has no name")?.to_string_lossy().into_owned();
            let mut out = FORMAT.to_vec();
            out.extend(postcard::to_stdvec(&Backup { name, key, state })?);
            return Ok(out);
        }
    }
    bail!("{} doesn't hold the root's key: only the root anchor needs a backup", dir.display())
}

/// Puts a backup back into `dir`, which must not hold an anchor yet. Returns the root's name.
pub fn restore(dir: &Path, backup: &[u8]) -> Result<String> {
    let body = backup.strip_prefix(FORMAT).context("not a wired backup")?;
    let Backup { name, key, state } = postcard::from_bytes(body).context("the backup is damaged")?;
    ensure!(valid_name(&name), "the backup is damaged: bad name {name:?}");
    let state_path = state::anchor_path(dir);
    ensure!(!state_path.exists(), "{} already holds an anchor; restore into another directory", dir.display());
    let key_path = dir.join(format!("{name}.key"));
    if key_path.exists() {
        ensure!(fs::read(&key_path)? == key, "{} exists and is another key", key_path.display());
    }
    state::write_private(&key_path, &key)?;
    state::write_private(&state_path, &state)?;
    let disk = state::load_anchor(dir).and_then(|d| d.context("nothing was restored"));
    let checked = disk.and_then(|d| {
        ensure!(d.root == *SecretKey::from_bytes(&key).public().as_bytes(), "its key and state don't match");
        Ok(())
    });
    if let Err(e) = checked {
        let _ = fs::remove_file(&state_path);
        return Err(e.context("the backup is damaged"));
    }
    Ok(name)
}
