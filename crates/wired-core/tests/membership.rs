//! Allowlists, revocation, replicas, cached restarts and the admin socket.

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wired_core::{AnchorConfig, AnchorInfo, ErrorCode, Invite, Node, RelayInfo, RelayServe, RemoteError, SecretKey};

fn init_logs() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

fn local_anchor(replica_of: Option<Invite>) -> AnchorConfig {
    let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
    AnchorConfig { bind: lo, public_host: Some("127.0.0.1".into()), replica_of }
}

fn local_relay() -> RelayServe {
    let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
    RelayServe::Public { bind: lo, qad_bind: Some(lo), public_host: Some("127.0.0.1".into()) }
}

async fn root(name: &str) -> Node {
    Node::builder(name).anchor(local_anchor(None)).relay(local_relay()).ephemeral().spawn().await.unwrap()
}

async fn member(name: &str, invite: &str) -> anyhow::Result<Node> {
    Node::builder(name).invite(invite.parse()?).ephemeral().spawn().await
}

async fn member_with_key(name: &str, invite: &str, key: &SecretKey) -> anyhow::Result<Node> {
    Node::builder(name).invite(invite.parse()?).secret_key(key.clone()).ephemeral().spawn().await
}

fn code(e: &anyhow::Error) -> Option<ErrorCode> {
    e.downcast_ref::<RemoteError>().map(|r| r.code)
}

fn serve_echo(node: &Node, service: &str, allow: Option<&[&str]>) {
    let mut ln = match allow {
        Some(a) => node.listen_allow(service, a.iter().copied()).unwrap(),
        None => node.listen(service).unwrap(),
    };
    tokio::spawn(async move {
        while let Some(mut s) = ln.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                if s.read_to_end(&mut buf).await.is_ok() {
                    let _ = s.write_all(&buf).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });
}

async fn echo(from: &Node, target: &str) -> anyhow::Result<()> {
    let mut s = tokio::time::timeout(Duration::from_secs(20), from.dial(target)).await??;
    s.write_all(b"ping").await?;
    s.shutdown().await?;
    let mut out = Vec::new();
    s.read_to_end(&mut out).await?;
    anyhow::ensure!(out == b"ping", "bad echo {out:?}");
    Ok(())
}

/// Polls `cond` for up to `secs` seconds.
async fn eventually(secs: u64, mut cond: impl FnMut() -> bool) -> bool {
    for _ in 0..secs * 20 {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    cond()
}

#[tokio::test(flavor = "multi_thread")]
async fn allowlist_restricts_a_service_to_named_nodes() {
    init_logs();
    let vps = root("vps").await;
    let a = member("a", &vps.invite()).await.unwrap();
    let b = member("b", &vps.invite()).await.unwrap();
    serve_echo(&b, "admin", Some(&["a"]));

    echo(&a, "admin@b").await.unwrap();
    let denied = echo(&vps, "admin@b").await.unwrap_err();
    assert_eq!(code(&denied), Some(ErrorCode::Denied), "{denied:#}");

    for n in [a, b, vps] {
        n.close().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_cuts_off_immediately_and_rotates_the_invite() {
    init_logs();
    let vps = root("vps").await;
    let old_invite = vps.invite();
    let laptop_key = SecretKey::generate();
    let laptop = member_with_key("laptop", &old_invite, &laptop_key).await.unwrap();
    let desktop = member("desktop", &old_invite).await.unwrap();

    // An open stream from laptop to desktop, mid-conversation.
    let mut ln = desktop.listen("hold").unwrap();
    let mut held = laptop.dial("hold@desktop").await.unwrap();
    held.write_all(b"x").await.unwrap();
    let mut server_side = ln.accept().await.unwrap();

    let new_invite = vps.revoke("laptop").unwrap();
    assert_ne!(new_invite, old_invite);

    // Desktop drops the connection as soon as the revocation reaches it.
    let mut buf = [0u8; 8];
    let read = tokio::time::timeout(Duration::from_secs(5), server_side.read(&mut buf)).await;
    assert!(matches!(read, Ok(Err(_)) | Ok(Ok(1)) | Ok(Ok(0))), "stream survived revocation: {read:?}");
    let read = tokio::time::timeout(Duration::from_secs(5), held.read(&mut buf)).await.expect("laptop side hung");
    assert!(matches!(read, Err(_) | Ok(0)), "laptop could still read: {read:?}");

    // Laptop can no longer reach anyone, and cannot come back under any key.
    serve_echo(&desktop, "echo", None);
    assert!(echo(&laptop, "echo@desktop").await.is_err());
    let again = member_with_key("laptop", &new_invite, &laptop_key).await.unwrap_err();
    assert_eq!(code(&again), Some(ErrorCode::Denied), "{again:#}");
    let fresh_key = member("laptop2", &old_invite).await.unwrap_err();
    assert_eq!(code(&fresh_key), Some(ErrorCode::Unauthorized), "{fresh_key:#}");

    // The new invite works, the name is free again, and existing members are unaffected.
    let replacement = member("laptop", &new_invite).await.unwrap();
    echo(&replacement, "echo@desktop").await.unwrap();
    assert!(!vps.members().iter().any(|m| m.id == laptop_key.public()));

    for n in [replacement, laptop, desktop, vps] {
        n.close().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn replica_keeps_the_network_running_when_the_root_is_down() {
    init_logs();
    let vps = root("vps").await;
    let invite: Invite = vps.invite().parse().unwrap();

    // A replica must be approved before it can serve.
    let vps2 = Node::builder("vps2")
        .anchor(local_anchor(Some(invite.clone())))
        .relay(local_relay())
        .ephemeral()
        .spawn()
        .await
        .unwrap();
    assert!(!vps.members().iter().any(|m| m.name == "vps2"));
    vps.approve_anchor(vps2.id()).unwrap();
    assert!(
        eventually(20, || vps.members().iter().any(|m| m.name == "vps2" && m.anchor)).await,
        "replica never registered"
    );

    let laptop_key = SecretKey::generate();
    let laptop = member_with_key("laptop", &vps.invite(), &laptop_key).await.unwrap();
    let desktop = member("desktop", &vps.invite()).await.unwrap();
    serve_echo(&desktop, "echo", None);
    assert!(eventually(10, || laptop.members().iter().any(|m| m.name == "vps2")).await);
    assert!(eventually(10, || vps2.members().iter().any(|m| m.name == "desktop")).await);

    // Invites issued from now on list both anchors.
    let invite: Invite = vps.invite().parse().unwrap();
    assert_eq!(invite.anchors.len(), 2);
    vps.close().await;

    // A known node restarts with the root gone: it renews at the replica, and
    // its replica-issued certificate is accepted by peers.
    laptop.close().await;
    let laptop =
        tokio::time::timeout(Duration::from_secs(20), member_with_key("laptop", &invite.encode(), &laptop_key))
            .await
            .expect("restart hung")
            .unwrap();
    echo(&laptop, "echo@desktop").await.unwrap();

    // New keys still need the root.
    let stranger = Node::builder("stranger")
        .invite(invite)
        .join_timeout(Duration::from_secs(1))
        .ephemeral()
        .spawn()
        .await
        .unwrap_err();
    assert_eq!(code(&stranger), Some(ErrorCode::NotPrimary), "{stranger:#}");

    for n in [laptop, desktop, vps2] {
        n.close().await;
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("wired-{tag}-{}", rand::random::<u64>()))
}

#[tokio::test(flavor = "multi_thread")]
async fn member_starts_from_cache_when_no_anchor_is_reachable() {
    init_logs();
    let vps = root("vps").await;
    let invite = vps.invite();
    let dir = temp_dir("cache");
    let laptop = Node::builder("laptop").invite(invite.parse().unwrap()).state_dir(&dir).spawn().await.unwrap();
    let id = laptop.id();
    laptop.close().await;
    vps.close().await;

    let laptop = tokio::time::timeout(
        Duration::from_secs(30),
        Node::builder("laptop").invite(invite.parse().unwrap()).state_dir(&dir).spawn(),
    )
    .await
    .expect("cached start hung")
    .expect("cached start failed");
    assert_eq!(laptop.id(), id);
    assert!(laptop.members().iter().any(|m| m.name == "vps"));
    laptop.close().await;
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn member_with_an_expired_certificate_rejoins_with_its_old_invite() {
    init_logs();
    let vps = root("vps").await;
    let old_invite = vps.invite();
    let dir = temp_dir("expired");
    let spawn_laptop = |invite: &str| Node::builder("laptop").invite(invite.parse().unwrap()).state_dir(&dir).spawn();
    let laptop = spawn_laptop(&old_invite).await.unwrap();
    let id = laptop.id();
    let desktop = member("desktop", &old_invite).await.unwrap();
    serve_echo(&desktop, "echo", None);
    laptop.close().await;

    // Laptop stays offline past its certificate while a revocation rotates the secret.
    let other = member("other", &old_invite).await.unwrap();
    let new_invite = vps.revoke("other").unwrap();
    assert_ne!(new_invite, old_invite);
    let mut disk = wired_core::state::load_member(&dir, "laptop").unwrap().unwrap();
    disk.cert.body.expires = 1;
    wired_core::state::save_member(&dir, "laptop", &disk).unwrap();

    // Its key is still registered, so it renews without the (now stale) secret.
    let laptop = tokio::time::timeout(Duration::from_secs(30), spawn_laptop(&old_invite))
        .await
        .expect("rejoin hung")
        .expect("member with an expired certificate could not rejoin");
    assert_eq!(laptop.id(), id);
    echo(&laptop, "echo@desktop").await.unwrap();

    // The old invite still adds no new keys.
    let stranger = member("stranger", &old_invite).await.unwrap_err();
    assert_eq!(code(&stranger), Some(ErrorCode::Unauthorized), "{stranger:#}");

    for n in [laptop, desktop, other, vps] {
        n.close().await;
    }
    std::fs::remove_dir_all(dir).ok();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn admin_socket_and_root_restart() {
    init_logs();
    let dir = temp_dir("admin");
    let spawn_root = || Node::builder("vps").anchor(local_anchor(None)).relay(local_relay()).state_dir(&dir).spawn();
    let vps = spawn_root().await.unwrap();
    let laptop = member("laptop", &vps.invite()).await.unwrap();

    let members = wired_core::admin::request(&dir, "members").await.unwrap();
    assert!(members.contains("laptop\t") && members.contains("vps\t"), "{members}");
    let bad = wired_core::admin::request(&dir, "revoke ghost").await.unwrap_err();
    assert!(format!("{bad}").contains("unknown node"), "{bad}");

    // The registry survives a restart; the network keeps its identity.
    let old: Invite = vps.invite().parse().unwrap();
    vps.close().await;
    let vps = spawn_root().await.unwrap();
    let new: Invite = vps.invite().parse().unwrap();
    assert_eq!((new.network_id, new.root, &new.secret), (old.network_id, old.root, &old.secret));
    assert!(vps.members().iter().any(|m| m.name == "laptop"));

    let out = wired_core::admin::request(&dir, "revoke laptop").await.unwrap();
    assert!(out.trim().starts_with("wired1"), "{out}");
    assert!(!vps.members().iter().any(|m| m.name == "laptop"));

    laptop.close().await;
    vps.close().await;
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_root_restored_from_older_state_catches_up_from_its_replica() {
    init_logs();
    let dir = temp_dir("restore");
    let spawn_root = || Node::builder("vps").anchor(local_anchor(None)).state_dir(&dir).spawn();
    let vps = spawn_root().await.unwrap();
    let vps2 = Node::builder("vps2")
        .anchor(local_anchor(Some(vps.invite().parse().unwrap())))
        .ephemeral()
        .spawn()
        .await
        .unwrap();
    vps.approve_anchor(vps2.id()).unwrap();
    assert!(eventually(20, || vps.members().iter().any(|m| m.name == "vps2" && m.anchor)).await);
    let eve_key = SecretKey::generate();
    let eve = member_with_key("eve", &vps.invite(), &eve_key).await.unwrap();
    let bob = member("bob", &vps.invite()).await.unwrap();
    let knows = |n: &Node, name: &str| n.members().iter().any(|m| m.name == name);
    assert!(eventually(10, || knows(&vps2, "eve") && knows(&vps2, "bob")).await);

    // Back up the root's state, then revoke eve.
    let state = wired_core::state::anchor_path(&dir);
    let backup = std::fs::read(&state).unwrap();
    vps.revoke("eve").unwrap();
    assert!(eventually(10, || !knows(&vps2, "eve")).await, "the replica never applied the revocation");
    eve.close().await;

    // Restore the backup and restart the root: it takes the newer state from its replica.
    vps.close().await;
    std::fs::write(&state, backup).unwrap();
    let vps = spawn_root().await.unwrap();
    assert!(!knows(&vps, "eve"), "the restored root forgot eve's revocation");
    let again = member_with_key("eve", &vps.invite(), &eve_key).await.unwrap_err();
    assert_eq!(code(&again), Some(ErrorCode::Denied), "{again:#}");

    // And its decisions reach the network.
    vps.revoke("bob").unwrap();
    assert!(eventually(20, || !knows(&vps2, "bob")).await, "the replica ignored the restarted root");

    for n in [bob, vps2, vps] {
        n.close().await;
    }
    std::fs::remove_dir_all(dir).ok();
}

/// The invite is a credential; a replica needs it only the first time.
#[tokio::test(flavor = "multi_thread")]
async fn a_replica_restarts_from_saved_state_without_the_invite() {
    init_logs();
    let vps = root("vps").await;
    let dir = temp_dir("replica");
    let spawn_replica =
        |invite: Option<Invite>| Node::builder("vps2").anchor(local_anchor(invite)).state_dir(&dir).spawn();
    let vps2 = spawn_replica(Some(vps.invite().parse().unwrap())).await.unwrap();
    vps.approve_anchor(vps2.id()).unwrap();
    assert!(eventually(20, || vps.members().iter().any(|m| m.name == "vps2" && m.anchor)).await);
    let id = vps2.id();
    vps2.close().await;

    let vps2 = spawn_replica(None).await.unwrap();
    assert_eq!(vps2.id(), id);
    assert!(!vps2.is_root());
    let laptop = member("laptop", &vps.invite()).await.unwrap();
    assert!(eventually(20, || vps2.members().iter().any(|m| m.name == "laptop")).await, "the replica isn't syncing");
    for n in [laptop, vps2, vps] {
        n.close().await;
    }
    std::fs::remove_dir_all(dir).ok();
}

/// A replica started with an invite again, one listing an anchor and a relay the network no
/// longer has, keeps its saved state as the root signed it: the invite only helps it find the
/// network, and what it saves and serves still verifies.
#[tokio::test(flavor = "multi_thread")]
async fn a_replica_restarted_with_an_invite_keeps_only_what_the_root_signed() {
    init_logs();
    let vps = root("vps").await;
    let dir = temp_dir("replica-invite");
    let spawn_replica =
        |invite: Invite| Node::builder("vps2").anchor(local_anchor(Some(invite))).state_dir(&dir).spawn();
    let vps2 = spawn_replica(vps.invite().parse().unwrap()).await.unwrap();
    vps.approve_anchor(vps2.id()).unwrap();
    assert!(eventually(20, || vps.members().iter().any(|m| m.name == "vps2" && m.anchor)).await);
    vps2.close().await;

    let mut stale: Invite = vps.invite().parse().unwrap();
    let gone = RelayInfo { url: "http://127.0.0.1:9".into(), pin: None, qad_port: None, owner: None };
    stale.relays.push(gone.clone());
    stale.anchors.push(AnchorInfo { id: *SecretKey::generate().public().as_bytes(), addrs: vec![] });
    let vps2 = spawn_replica(stale).await.unwrap();
    let saved = wired_core::state::load_anchor(&dir).unwrap().unwrap().snapshot;
    saved.verify(&vps.id()).expect("the replica saved a snapshot the root didn't sign");
    assert!(!saved.relays.contains(&gone));
    assert!(eventually(20, || !vps2.relays().contains(&gone)).await, "the replica still lists the invite's relay");

    // And it keeps syncing.
    let laptop = member("laptop", &vps.invite()).await.unwrap();
    assert!(eventually(20, || vps2.members().iter().any(|m| m.name == "laptop")).await, "the replica isn't syncing");
    for n in [laptop, vps2, vps] {
        n.close().await;
    }
    std::fs::remove_dir_all(dir).ok();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_revoke_that_cannot_be_saved_takes_effect_but_reports_it() {
    init_logs();
    let dir = temp_dir("unsaved");
    let spawn_root = || Node::builder("vps").anchor(local_anchor(None)).relay(local_relay()).state_dir(&dir).spawn();
    let vps = spawn_root().await.unwrap();
    let laptop = member("laptop", &vps.invite()).await.unwrap();

    // A directory where the temporary file goes makes every save fail.
    let block = dir.join("anchor").join("state.tmp");
    std::fs::create_dir(&block).unwrap();
    let failed = wired_core::admin::request(&dir, "revoke laptop").await.unwrap_err();
    assert!(format!("{failed}").contains("saving it failed"), "{failed}");
    assert!(!vps.members().iter().any(|m| m.name == "laptop"), "the revocation must stand");

    // What the message says to do saves the revocation too.
    std::fs::remove_dir(&block).unwrap();
    wired_core::admin::request(&dir, "rotate").await.unwrap();
    laptop.close().await;
    vps.close().await;
    let vps = spawn_root().await.unwrap();
    assert!(!vps.members().iter().any(|m| m.name == "laptop"));
    vps.close().await;
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_root_comes_back_from_a_backup_file() {
    init_logs();
    let (dir, other) = (temp_dir("backup"), temp_dir("restored"));
    let spawn = |dir: &PathBuf| Node::builder("vps").anchor(local_anchor(None)).state_dir(dir).spawn();
    let vps = spawn(&dir).await.unwrap();
    let laptop = member("laptop", &vps.invite()).await.unwrap();
    let backup = wired_core::backup::create(&dir).unwrap();
    let id = vps.id();
    laptop.close().await;
    vps.close().await;

    assert!(wired_core::backup::restore(&dir, &backup).is_err(), "overwrote a live state directory");
    assert!(wired_core::backup::restore(&other, &backup[..backup.len() / 2]).is_err());
    assert_eq!(wired_core::backup::restore(&other, &backup).unwrap(), "vps");
    let vps = spawn(&other).await.unwrap();
    assert_eq!(vps.id(), id);
    assert!(vps.members().iter().any(|m| m.name == "laptop"));
    vps.close().await;
    for d in [dir, other] {
        std::fs::remove_dir_all(d).ok();
    }
}
