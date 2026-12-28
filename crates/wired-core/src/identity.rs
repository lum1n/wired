//! Forwarding HTTP to a local server with headers that say which node is calling.

use std::{convert::Infallible, sync::Weak};

use anyhow::Result;
use http_body_util::{Either, Empty};
use hyper::{
    HeaderMap, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{self, HeaderName, HeaderValue},
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpStream;
use tracing::{debug, warn};

use crate::node::{Inner, PeerInfo, Stream};

const NODE: HeaderName = HeaderName::from_static("wired-node");
const NODE_ID: HeaderName = HeaderName::from_static("wired-node-id");
const TAGS: HeaderName = HeaderName::from_static("wired-tags");

type Body = Either<Incoming, Empty<Bytes>>;

/// Serves HTTP/1.1 on `stream`, passing each request on to `target` with the caller's identity.
pub(crate) async fn serve(stream: Stream, target: &str, node: Weak<Inner>) -> Result<()> {
    let peer = stream.peer().clone();
    let service = service_fn(|req| {
        let (peer, node) = (peer.clone(), node.clone());
        async move {
            let tags = node.upgrade().map(|n| n.tags_of(&peer.name)).unwrap_or_default();
            Ok::<_, Infallible>(pass_on(req, target, &peer, &tags).await.unwrap_or_else(|e| {
                warn!(%target, "expose: {e:#}");
                let mut res = Response::new(Either::Right(Empty::new()));
                *res.status_mut() = StatusCode::BAD_GATEWAY;
                res
            }))
        }
    });
    hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .half_close(true)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await?;
    Ok(())
}

async fn pass_on(mut req: Request<Incoming>, target: &str, peer: &PeerInfo, tags: &[String]) -> Result<Response<Body>> {
    identify(req.headers_mut(), peer, tags)?;
    let upgrade = req.headers().contains_key(header::UPGRADE).then(|| hyper::upgrade::on(&mut req));
    // A connection per request: it is local, and one kept open might be closed under us.
    let tcp = TcpStream::connect(target).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.with_upgrades().await {
            debug!("expose: {e}");
        }
    });
    let mut res = sender.send_request(req).await?;
    if res.status() == StatusCode::SWITCHING_PROTOCOLS
        && let Some(caller) = upgrade
    {
        let server = hyper::upgrade::on(&mut res);
        tokio::spawn(async move {
            if let (Ok(caller), Ok(server)) = tokio::join!(caller, server) {
                let _ = tokio::io::copy_bidirectional(&mut TokioIo::new(caller), &mut TokioIo::new(server)).await;
            }
        });
    }
    Ok(res.map(Either::Left))
}

/// Replaces anything the caller claims about itself with what its certificate says.
fn identify(headers: &mut HeaderMap, peer: &PeerInfo, tags: &[String]) -> Result<()> {
    // Many servers (CGI, WSGI) read `Wired_Node` and `Wired-Node` as the same header.
    let claimed: Vec<HeaderName> =
        headers.keys().filter(|n| n.as_str().replace('_', "-").starts_with("wired-")).cloned().collect();
    for name in claimed {
        headers.remove(name);
    }
    // `Connection` can name headers for the next proxy to drop (ours, say), and trailers could
    // carry ones we don't see here.
    let upgrading = headers.contains_key(header::UPGRADE);
    headers.remove(header::CONNECTION);
    headers.remove(header::TRAILER);
    headers.remove(header::TE);
    if upgrading {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    }
    headers.insert(NODE, HeaderValue::from_str(&peer.name)?);
    headers.insert(NODE_ID, HeaderValue::from_str(&peer.id.to_string())?);
    if !tags.is_empty() {
        headers.insert(TAGS, HeaderValue::from_str(&tags.join(","))?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_caller_cannot_claim_an_identity() {
        let peer = PeerInfo { name: "laptop".into(), id: iroh::SecretKey::generate().public() };
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("wired-node", "vps"),
            ("wired_node", "vps"),
            ("wired-tags", "admin"),
            ("connection", "close, wired-node"),
            ("trailer", "wired-node"),
            ("x-other", "kept"),
        ] {
            h.append(HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_static(v));
        }
        identify(&mut h, &peer, &[]).unwrap();
        assert_eq!(h.get_all("wired-node").iter().collect::<Vec<_>>(), ["laptop"]);
        assert_eq!(h["wired-node-id"], peer.id.to_string());
        assert_eq!(h["x-other"], "kept");
        for gone in ["wired_node", "wired-tags", "connection", "trailer"] {
            assert!(!h.contains_key(gone), "{gone}");
        }

        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        identify(&mut h, &peer, &["a".into(), "b".into()]).unwrap();
        assert_eq!((&h["connection"], &h["wired-tags"]), (&"upgrade".parse().unwrap(), &"a,b".parse().unwrap()));
    }
}
