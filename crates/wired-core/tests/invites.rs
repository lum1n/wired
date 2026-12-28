//! Limited invites, tags, restarting without an invite, caller identity, and status.

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use wired_core::{AnchorConfig, ErrorCode, ExposeOptions, InviteOptions, Node, RelayServe, RemoteError};

fn lo() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn root_builder() -> wired_core::Builder {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let anchor = AnchorConfig { bind: lo(), public_host: Some("127.0.0.1".into()), replica_of: None };
    let relay = RelayServe::Public { bind: lo(), qad_bind: Some(lo()), public_host: Some("127.0.0.1".into()) };
    Node::builder("vps").anchor(anchor).relay(relay)
}

async fn root() -> Node {
    root_builder().ephemeral().spawn().await.unwrap()
}

async fn member(name: &str, invite: &str) -> anyhow::Result<Node> {
    Node::builder(name).invite(invite.parse()?).ephemeral().spawn().await
}

fn temp_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("wired-{tag}-{}", rand::random::<u64>()))
}

fn refused(r: anyhow::Result<Node>) -> String {
    let e = r.expect_err("joined, but should have been refused");
    let remote = e.downcast_ref::<RemoteError>().unwrap_or_else(|| panic!("not a refusal: {e:#}"));
    assert_eq!(remote.code, ErrorCode::Unauthorized, "{e:#}");
    remote.message.clone()
}

async fn close(nodes: impl IntoIterator<Item = Node>) {
    for n in nodes {
        n.close().await;
    }
}

async fn eventually(mut cond: impl FnMut() -> bool) -> bool {
    for _ in 0..200 {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    cond()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_single_use_invite_adds_one_node_however_many_try_at_once() {
    let vps = root().await;
    let invite = vps.create_invite(InviteOptions::default()).unwrap();
    let (a, b, c) = tokio::join!(member("a", &invite), member("b", &invite), member("c", &invite));
    let (joined, failed): (Vec<_>, Vec<_>) = [a, b, c].into_iter().partition(Result::is_ok);
    assert_eq!((joined.len(), failed.len()), (1, 2));
    for f in failed {
        assert!(refused(f).contains("already used"));
    }
    assert!(vps.invites().is_empty());
    refused(member("d", &invite).await);
    // The network's own invite is unaffected.
    let e = member("e", &vps.invite()).await.unwrap();
    close(joined.into_iter().map(Result::unwrap).chain([e, vps])).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invite_is_held_to_its_name_uses_and_expiry() {
    let vps = root().await;
    let tags = ["backend".to_string()].into();
    let named = InviteOptions { name: Some("laptop".into()), tags, ..Default::default() };
    let invite = vps.create_invite(named.clone()).unwrap();
    assert!(refused(member("desktop", &invite).await).contains("only for \"laptop\""));
    assert_eq!(vps.invites()[0].uses, 1, "a refused join must not use the invite up");
    let laptop = member("laptop", &invite).await.unwrap();
    let listed = vps.members().into_iter().find(|m| m.name == "laptop").unwrap();
    assert_eq!(listed.tags, ["backend"]);
    assert!(vps.create_invite(named).is_err(), "the name is taken");

    let twice = vps.create_invite(InviteOptions { uses: 2, ..Default::default() }).unwrap();
    let a = member("a", &twice).await.unwrap();
    let b = member("b", &twice).await.unwrap();
    refused(member("c", &twice).await);

    let short = InviteOptions { expires_in: Duration::from_secs(1), ..Default::default() };
    let short = vps.create_invite(short).unwrap();
    tokio::time::sleep(Duration::from_millis(2100)).await;
    refused(member("c", &short).await);

    let cancelled = vps.create_invite(InviteOptions::default()).unwrap();
    vps.cancel_invite(&vps.invites()[0].id).unwrap();
    refused(member("c", &cancelled).await);

    // Whoever is being revoked may have seen an open invite.
    let open = vps.create_invite(InviteOptions::default()).unwrap();
    vps.revoke("a").unwrap();
    refused(member("c", &open).await);
    assert!(laptop.create_invite(InviteOptions::default()).is_err(), "only the root makes invites");
    close([laptop, a, b, vps]).await;
}

/// The relay has to admit the invite's holder before the network knows its key, and no longer.
#[tokio::test(flavor = "multi_thread")]
async fn a_limited_invite_works_through_a_relay_alone() {
    let vps = root().await;
    let invite = vps.create_invite(InviteOptions::default()).unwrap();
    let through_relay = |name: &str| {
        let b = Node::builder(name).invite(invite.parse().unwrap()).relay_only().ephemeral();
        b.join_timeout(Duration::from_secs(1)).spawn()
    };
    let a = through_relay("a").await.unwrap();
    a.ping("vps").await.unwrap();
    assert!(through_relay("b").await.is_err());
    close([a, vps]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn open_invites_and_tags_survive_a_restart_of_the_root() {
    let dir = temp_dir("invites");
    let vps = root_builder().state_dir(&dir).spawn().await.unwrap();
    let keep = vps.create_invite(InviteOptions::default()).unwrap();
    vps.set_tags("vps", ["edge"]).unwrap();
    vps.close().await;
    let vps = root_builder().state_dir(&dir).spawn().await.unwrap();
    assert_eq!((vps.invites().len(), &vps.members()[0].tags[..]), (1, &["edge".to_string()][..]));
    // The invite lists the port the root had before, so take this run's addresses.
    let mut invite: wired_core::Invite = vps.invite().parse().unwrap();
    invite.secret = keep.parse::<wired_core::Invite>().unwrap().secret;
    let a = member("a", &invite.encode()).await.unwrap();
    close([a, vps]).await;
    std::fs::remove_dir_all(dir).ok();
}

/// A backup taken while an invite was open must not bring it back once it has been used.
#[tokio::test(flavor = "multi_thread")]
async fn restoring_the_root_does_not_revive_a_used_invite() {
    let (dir, backup) = (temp_dir("revive"), temp_dir("revive-old"));
    let vps = root_builder().state_dir(&dir).spawn().await.unwrap();
    let anchor =
        AnchorConfig { bind: lo(), public_host: Some("127.0.0.1".into()), replica_of: vps.invite().parse().ok() };
    let relay = RelayServe::Public { bind: lo(), qad_bind: None, public_host: Some("127.0.0.1".into()) };
    let vps2 = Node::builder("vps2").anchor(anchor).relay(relay).ephemeral().spawn().await.unwrap();
    vps.approve_anchor(vps2.id()).unwrap();
    assert!(eventually(|| vps.members().iter().any(|m| m.name == "vps2")).await);

    let invite = vps.create_invite(InviteOptions::default()).unwrap();
    std::fs::create_dir_all(backup.join("anchor")).unwrap();
    std::fs::copy(dir.join("anchor/state"), backup.join("anchor/state")).unwrap();
    std::fs::copy(dir.join("vps.key"), backup.join("vps.key")).unwrap();
    let a = member("a", &invite).await.unwrap();
    assert!(eventually(|| vps2.members().iter().any(|m| m.name == "a")).await);
    vps.close().await;

    let vps = root_builder().state_dir(&backup).spawn().await.unwrap();
    assert!(vps.members().iter().any(|m| m.name == "a"), "did not catch up");
    assert!(vps.invites().is_empty(), "a used invite came back");
    close([a, vps2, vps]).await;
    for d in [dir, backup] {
        std::fs::remove_dir_all(d).ok();
    }
}

/// Saving takes the same locks as changing the network. Taken in another order, two changes at
/// once froze the anchor for good.
#[tokio::test(flavor = "multi_thread")]
async fn a_root_that_saves_its_state_takes_changes_at_once() {
    let dir = temp_dir("at-once");
    let vps = root_builder().state_dir(&dir).spawn().await.unwrap();
    let (done, all_done) = std::sync::mpsc::channel();
    for i in 0..4 {
        let (vps, done) = (vps.clone(), done.clone());
        std::thread::spawn(move || {
            for _ in 0..50 {
                vps.create_invite(InviteOptions::default()).unwrap();
                if i == 0 {
                    vps.rotate_invite().unwrap();
                }
            }
            done.send(()).unwrap();
        });
    }
    for _ in 0..4 {
        if all_done.recv_timeout(Duration::from_secs(30)).is_err() {
            // A panic would wait forever for the runtime's own stuck threads.
            eprintln!("the anchor is deadlocked, or a change failed");
            std::process::abort();
        }
    }
    close([vps]).await;
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn tags_decide_who_may_use_a_service() {
    let vps = root().await;
    let a = member("a", &vps.invite()).await.unwrap();
    let b = member("b", &vps.invite()).await.unwrap();
    let mut ln = b.listen_allow("api", ["tag:backend"]).unwrap();
    tokio::spawn(async move { while ln.accept().await.is_some() {} });
    assert!(b.listen_allow("bad", ["tag:Not Valid"]).is_err());

    let denied = a.dial("api@b").await.unwrap_err();
    assert_eq!(denied.downcast_ref::<RemoteError>().map(|r| r.code), Some(ErrorCode::Denied), "{denied:#}");
    vps.set_tags("a", ["backend"]).unwrap();
    let tagged = |want: bool| b.members().iter().any(|m| m.name == "a" && m.tags.is_empty() != want);
    assert!(eventually(|| tagged(true)).await);
    a.dial("api@b").await.unwrap();
    vps.set_tags("a", [""; 0]).unwrap();
    assert!(eventually(|| tagged(false)).await);
    assert!(a.dial("api@b").await.is_err());

    assert!(a.set_tags("a", ["backend"]).is_err(), "only the root tags nodes");
    assert!(vps.set_tags("ghost", ["backend"]).is_err());
    // A node that later gets the name doesn't inherit the tags.
    vps.set_tags("a", ["backend"]).unwrap();
    let fresh = vps.revoke("a").unwrap();
    let a2 = member("a", &fresh).await.unwrap();
    assert!(a2.dial("api@b").await.is_err());
    close([a, a2, b, vps]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_restarts_without_an_invite() {
    let dir = temp_dir("no-invite");
    let vps = root().await;
    let laptop = || Node::builder("laptop").state_dir(&dir);
    let e = laptop().spawn().await.unwrap_err();
    assert!(format!("{e:#}").contains("no invite given"), "{e:#}");
    let invite = vps.create_invite(InviteOptions::default()).unwrap();
    laptop().invite(invite.parse().unwrap()).spawn().await.unwrap().close().await;
    let again = laptop().spawn().await.unwrap();
    again.ping("vps").await.unwrap();
    // The spent invite left in the environment does no harm either.
    again.close().await;
    let again = laptop().invite(invite.parse().unwrap()).spawn().await.unwrap();
    close([again, vps]).await;
    std::fs::remove_dir_all(dir).ok();
}

/// An HTTP server that answers each request with its head, and echoes after an upgrade.
async fn head_server() -> SocketAddr {
    let l = TcpListener::bind(lo()).await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let head = read_head(&mut s).await;
                if head.contains("upgrade: echo") {
                    let ok = "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: echo\r\n\r\n";
                    s.write_all(ok.as_bytes()).await.unwrap();
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    return;
                }
                let res = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{head}", head.len());
                s.write_all(res.as_bytes()).await.unwrap();
            });
        }
    });
    addr
}

async fn read_head(s: &mut (impl AsyncReadExt + Unpin)) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap().to_ascii_lowercase()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exposed_http_service_learns_who_is_calling() {
    let vps = root().await;
    let a = member("a", &vps.invite()).await.unwrap();
    vps.set_tags("a", ["x", "y"]).unwrap();
    let options = ExposeOptions { http_identity: true, ..Default::default() };
    let _task = vps.expose_with("web", head_server().await.to_string(), options).unwrap();

    // Two requests on one connection, each claiming to be someone else.
    let mut s = a.dial("web@vps").await.unwrap();
    for path in ["one", "two"] {
        let req = format!("GET /{path} HTTP/1.1\r\nHost: x\r\nWired-Node: vps\r\nWired_Node: vps\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let head = tokio::time::timeout(Duration::from_secs(10), read_head(&mut s)).await.unwrap();
        assert!(head.starts_with("http/1.1 200"), "{head}");
        let seen = read_head(&mut s).await;
        assert!(seen.starts_with(&format!("get /{path} ")), "{seen}");
        assert!(seen.contains("wired-node: a\r\n") && seen.contains("wired-tags: x,y\r\n"), "{seen}");
        assert!(seen.contains(&format!("wired-node-id: {}\r\n", a.id())) && !seen.contains("vps"), "{seen}");
    }

    let mut s = a.dial("web@vps").await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n").await.unwrap();
    let head = tokio::time::timeout(Duration::from_secs(10), read_head(&mut s)).await.unwrap();
    assert!(head.starts_with("http/1.1 101"), "{head}");
    s.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf, b"ping");

    // Nothing listening there: the caller hears so.
    let options = ExposeOptions { http_identity: true, ..Default::default() };
    let _task = vps.expose_with("down", "127.0.0.1:1", options).unwrap();
    let mut s = a.dial("down@vps").await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    assert!(read_head(&mut s).await.starts_with("http/1.1 502"));
    close([a, vps]).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_member_answers_status_and_ping_on_its_admin_socket() {
    use wired_core::admin;
    let dir = temp_dir("member-admin");
    let vps = root().await;
    let laptop = Node::builder("laptop").invite(vps.invite().parse().unwrap()).state_dir(&dir).spawn().await.unwrap();
    let _ln = laptop.listen("api").unwrap();
    assert!(eventually(|| laptop.status().anchor.is_some()).await);
    let running = admin::running(&dir).await;
    let [(Some(name), sock)] = &running[..] else { panic!("{running:?}") };
    assert_eq!(name, "laptop");
    let ping = admin::request_at(sock, "ping vps").await.unwrap();
    assert!(ping.contains(" ms\t"), "{ping}");
    let status = admin::request_at(sock, "status").await.unwrap();
    for part in ["laptop (member)", "certificate: valid for ", "in session with vps", "services: api", "peer: vps "] {
        assert!(status.contains(part), "no {part:?} in {status}");
    }
    assert!(admin::request_at(sock, "ping ghost").await.is_err());
    assert!(admin::request_at(sock, "revoke vps").await.is_err(), "a member can't administer the network");

    // A socket left behind by a node that is gone is not listed.
    laptop.close().await;
    assert!(eventually(|| std::os::unix::net::UnixStream::connect(sock).is_err()).await);
    assert!(admin::running(&dir).await.is_empty());
    vps.close().await;
    std::fs::remove_dir_all(dir).ok();
}
