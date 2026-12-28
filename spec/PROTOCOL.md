# Wired protocol, version 4

This document is normative for every Wired implementation and binding.

`Join` and `Hello` carry the protocol version, 4. A node refuses any other version with `BadVersion`. Version 2 added the root's signature to snapshots; version 3 added the relay token to them; version 4 added tags and limited invites to them, and `Ping`. Every node in a network must run the same version. The ALPN, signature contexts and invite format still say `wired/1`; they did not change.

## Transport

- Every node is an iroh endpoint. Its identity is an Ed25519 key, and its endpoint id is the public key.
- Connections are QUIC with TLS 1.3, authenticated by raw public keys, using ALPN `wired/1`.
- NAT traversal (hole punching) and relay fallback are iroh's job. The only relays are the ones listed in the network state. No third-party relays or discovery services are used.

## Relays

- Relays are how nodes on different networks find each other, and what traffic falls back to when NAT traversal fails.
- They hold no keys and only ever see ciphertext.
- Any node can serve one. Nodes connect to every listed relay as needed.

A relay is listed as `RelayInfo { url, pin, qad_port, owner }`. There are two kinds:
- **Public:** on a reachable host. HTTPS uses a self-signed certificate made from the serving node's key. `pin` is that key, and clients accept the certificate only if it carries it, and only for the host in `url`: a pin never vouches for another relay's host. QUIC address discovery runs on `qad_port`.
- **Behind a proxy:** a TLS-terminating proxy (exe.dev, nginx, Caddy) forwards `/relay` (a WebSocket) and `/ping` at the root of `url` to the relay's plain-HTTP socket. `pin` is `None`, so clients check the certificate against the usual CA roots: Mozilla's, and the system's (which honor `SSL_CERT_FILE` and `SSL_CERT_DIR`). There is no address discovery.

**Access.** Relays admit a client only when its key is not denied and either:
- its key is in `members`, or is the root's or the relay's own; or
- it presents `Authorization: Bearer hex(t)`, where `t` is `relay_token` or a key of `invite_tokens` that hasn't expired, so a node can join through the relay before the network knows its key.

`relay_token = SHA-256("wired/1 relay-token" ‖ network_id ‖ S)[..16]`. The root puts the current one in the snapshot. Rotating `S` (as revoking does) rotates it, so an old invite no longer gets a fresh key onto the relays. A node presents the token of the `S` it knows: members get in by key, so it doesn't matter when that is stale. A relay whose node has no snapshot the root signed yet uses the token of the `S` in its invite.

A limited invite's token is computed the same way from its own secret, and is in the snapshot as long as the invite is open.

Clients must use iroh's relay protocol v3, which signs the URL the client dialed. A relay accepts only the URL it is served at (and its local address, for its own node), so another relay can't replay a client's handshake to it. A relay the root adds must therefore be listed under the same URL its node serves it at.

The tokens keep strangers off the relay's bandwidth; they are not what protects traffic.

A relay closes any connection it hasn't admitted within 30 seconds, and lets at most 256 wait at once.

**Listing.** A relay gets into the network in one of two ways:
- The root adds it (`add_relay`). This is needed to bootstrap: a node can only join through a relay that the root is already connected to.
- A node that serves one announces it in `Join`, and the root records it with that node as `owner`, unless the root already listed that URL. Revoking the owner removes its relays.

Relay URLs are origins (`https://host[:port]`, or `http://` for testing) of at most 256 bytes. A member lists at most one relay: a new announcement replaces its earlier one. It never replaces or claims a listing another node owns, nor one the root added (owner `None`): that stays the root's, and revoking the member who serves it leaves it listed. A Public relay's `pin` must be the announcing node's key. Nodes skip any listed relay they cannot use, and still start.

## Roles

- **Root anchor.** It creates the network. Its key is the trust anchor, and it is the only place where the network's state can change: new keys, revocations, anchor approvals and relays. It needs no inbound reachability: it can sit behind NAT and reach everyone through relays.
- **Replica anchors.** They are approved by the root. They renew certificates for keys the network already knows, and push the network state to members.
- **Members.** Every other node.

## Network and invite

- A network has:
  - a random 16-byte `network_id`, fixed for its lifetime
  - the root's key
  - a 32-byte join secret `S`, which is rotated on revocation
- An invite string is `wired1` followed by lowercase RFC 4648 base32, without padding, of:

  ```
  postcard(Invite { version: 1, network_id, root, secret: S,
                    anchors: [AnchorInfo { id, addrs }], relays: [RelayInfo { url, pin, qad_port, owner }] })
  ‖ SHA-256(payload)[..4]
  ```

- The invite is a credential: anyone who holds it can add a new node until `S` is rotated. It is not needed again once a key has joined.

### Limited invites

The root can issue an invite that is limited in uses and time, and optionally to one name. It is an ordinary invite string whose `secret` is a random one of its own instead of `S`, so its holder uses it exactly like any other and never learns `S`. The root alone keeps `{ secret, uses, expires, name, tags }` for each; at most 256 are open at once.

- A join under it uses it once, in the same step that registers the name and key. A refused join doesn't.
- The nodes it adds get its `tags`.
- It is closed once used up, expired or cancelled. Rotating `S`, as revoking does, closes them all.
- A root that catches up from a replica's snapshot after a restore drops those whose token isn't in `invite_tokens` there.

## Framing

All control messages are frames: a u32 big-endian length (at most 1 MiB) followed by the postcard encoding of the message. The first frame on a connection, from a peer that hasn't authenticated yet, is at most 64 KiB. See `crates/wired-core/src/proto.rs`.

Every QUIC bidirectional stream starts with one `Open` frame from the side that opened it. The accepting side answers with one `Reply` frame. For `Watch`, the reply is a sequence of frames: one `State`, then `Delta`s.

## Certificates

```
cert.body        = { network_id, node_id, name, role: Member | Anchor, expires, issuer }
cert.sig         = Ed25519_sign(issuer_key, "wired/1 cert" ‖ postcard(cert.body))
cert.issuer_cert = the issuer's anchor certificate, if the issuer is not the root
```

- The root issues anchor certificates (valid 30 days) and member certificates (valid 24 hours). Replicas issue member certificates only.
- Holders renew once less than half the lifetime is left.

A certificate presented on a connection is valid when all of these hold:
1. `node_id` is the connection's remote key.
2. `network_id` matches.
3. `expires` is in the future.
4. Neither `node_id` nor `issuer` is in the network's `denied` set.
5. The signature checks out:
   - If `issuer` is the root, `sig` verifies under the root key.
   - Otherwise `issuer_cert` must:
     - belong to `issuer`
     - have role `Anchor`
     - be issued by the root and verify under the root key
     - itself pass checks 2–4

     and then `sig` must verify under `issuer`.

## Joining and renewal

The first stream a node opens to an anchor is `Open::Join { version, network_id, name, proof, anchor, relay }`, where:

```
proof = HMAC-SHA256(S, "wired/1 join-proof" ‖ node_id ‖ E)
E     = TLS exporter of the QUIC connection, label "wired/1 join", empty context, 32 bytes
```

The anchor checks, in order:
1. The version and the `network_id`.
2. The key is not denied.
3. Whether the key is already registered:
   - **Registered key.** `name` must equal its registered name. No proof is needed: the TLS handshake proved possession of the key. Any anchor may renew it.
   - **New key.** It is accepted only at the root. `proof` must verify under the current `S` or the secret of an open limited invite, compared in constant time, and `name` must be unclaimed. The root records the name and the key atomically.
4. If `anchor` (an `AnchorInfo`) is present, the key must have been approved on the root. The root then records the key as an anchor and issues an anchor certificate.
5. If `relay` (a `RelayInfo`) is present, it must be valid (see Listing) or the join is refused. The root lists that relay with the joining key as its owner.

On success, the reply is `Reply::Joined { cert, anchor }`, where `anchor` is the answering anchor's own certificate. The joining node verifies both. Later `Join` streams on the same connection renew the certificate.

## Network state

```
Snapshot { version, members: name → key, denied: {key}, anchors: [AnchorInfo], relays: [RelayInfo],
           relay_token, invite_tokens: token → expiry, tags: name → {tag}, secret, sig }
sig = Ed25519_sign(root_key, "wired/1 snapshot" ‖ postcard(snapshot with secret = None, sig = []))
```

- The root owns the snapshot. On every change it sets `version = max(version + 1, now in Unix milliseconds)` and signs it. Versions never go back, even when the root restarts from older saved state.
- Other anchors pass the snapshot on unchanged. They can't alter it.
- A node sends `Open::Watch` to an anchor. The anchor sends `Reply::State(snapshot)` immediately. After that, for as long as the stream stays open, it sends a `Reply::Delta` on every change:

  ```
  Delta { from, to, members_set: name → key, members_removed: {name},
          denied_added: {key}, denied_removed: {key},
          anchors: Option<[AnchorInfo]>, relays: Option<[RelayInfo]>, relay_token: Option<[u8; 16]>,
          invite_tokens: Option<token → expiry>, tags_set: name → {tag}, secret, sig }
  ```

  - `from` is the version of the previous frame on the stream and `to` the new version. Several changes may arrive as one delta.
  - `members_set` holds the names that were added or whose key changed. `anchors` and `relays` are the full lists, sent only when they changed, as are `relay_token` and `invite_tokens`.
  - `tags_set` holds all the tags of each node whose tags changed. An empty set removes the entry.
  - `sig` is the root's signature on the snapshot at `to`.
  - The watcher applies a delta to the state of the previous frame *on this stream*, which can be older than the state it holds. It then handles the result like a full snapshot, signature check included. A delta whose `from` doesn't match is a protocol error: the watcher drops the session and reconnects.
- An anchor serves at most 4 `Watch` streams per peer at once, and refuses more with `Protocol`.
- `tags` has no entry for a node without tags. Revoking a node removes its entry. A node has at most 32 tags, spelled like names.
- `secret` is sent only to anchors, so replicas can hand out current invites. Members receive `None`. Each frame carries the current value.
- A node takes a snapshot only if `sig` verifies under the root key and `version` is higher than the one it has. Anything else is ignored.
- Each member and replica keeps one Watch session open:
  - It starts attempts at anchors root first, 2 seconds apart, and keeps the first that succeeds.
  - When attached to a replica, it goes back to the root every 5 minutes.
  - It reconnects with backoff from 1 to 30 seconds.
- Names resolve locally from `members`. There is no lookup request.
- A node starting with an invite and saved state the root signed keeps that state unchanged. It also tries the invite's anchors and relays until it hears from an anchor.
- A root that starts from saved state first asks the other anchors (`Watch`, waiting at most 5 seconds) for their snapshot. If one it signed is newer than its own, it continues from that one, so revocations made after a backup survive a restore.

## Peer connections

- The first stream between two nodes is `Open::Hello { version, cert }`. The acceptor checks the certificate and replies `Reply::Hello { cert }` with its own.
- Both sides also check that `members` maps the certificate's name to the peer's key, waiting up to 2 seconds for a node that just joined. Otherwise the acceptor refuses with `Unauthorized`. So an anchor can't certify a name for another key.
- Both sides must reject any other stream on the connection until this exchange has finished.
- The dialer must check that the peer's certificate carries the name it dialed.
- A connection lasts only as long as the peer's certificate: each side closes it when that certificate, or its `issuer_cert`, expires. To keep the connection, a node that renews its certificate sends `Hello` with the new one on every open connection. The reply carries the other side's current certificate, which replaces the one it showed before. A `Join` that renews on the connection counts as showing the certificate it gets back.

## Services

- `Open::Service { name }` asks for a byte stream to a service on the peer.
- The peer replies `ServiceOk` and the raw byte stream follows, or it replies `Error` and closes the stream.
- A service may have an allowlist of node names and tags (`tag:<tag>`). A peer that isn't on it by name or tag gets `Denied`. It is checked when a stream is opened, against the tags in the network state the peer serving it has then. Names are bound to keys by certificates and are unique in the network.
- Services are addressed as `service@node`.
- `Open::Ping` is answered with `Reply::Pong`, to measure a round trip.

## Revocation

Revoking a node on the root does the following:
1. Removes its name, adds its key to `denied`, removes it from `anchors` and any relays it owns, and rotates `S`.
2. Publishes the change. Every watching node closes its connections to the key, and to peers whose certificate it issued, and refuses them from then on.

Existing members keep working. A registered key renews without a proof, so a member that was offline past its certificate rejoins with the old invite. The old invite can no longer add nodes, and the revoked node can't rejoin under any key.

Limits:
- A node that is cut off from every anchor learns of a revocation when it reconnects. Until then, the revoked node's certificate expires within 24 hours anyway (a replica's within 30 days), and its connections close then.
- A member attached to a revoked replica learns of the revocation within 5 minutes, when it moves back to the root.

## Replicas

1. A replica starts with the network's invite. It is not trusted until an operator approves its key on the root (`wired approve <id>`).
2. The replica then sends `Join` with its `AnchorInfo` (and its `RelayInfo` if it serves one), receives an anchor certificate, and keeps a Watch session to replicate the snapshot.
3. If the root is down, existing members renew at replicas, peers keep verifying each other's certificates (chains end at the root key), and names keep resolving. Only new joins, revocations and approvals wait for the root.

### Losing the root

A replica can't become the root. Only the root holds the root key, and invites, certificates and every node's trust all name it. With the root key gone, nothing can issue anchor certificates. Replicas renew at the root once less than half their lifetime is left, so their certificates run out 15 to 30 days after the root's last renewal. Member certificates they issued stop verifying at the same time.

Recovery is one of these:
- **Restore the root's key and state** from a backup. The key never changes. Older state is brought up to date from a replica if one answers (see Network state). If none answers, the root publishes the older state at a `version` taken from its clock, so nodes apply it: joins, revocations and rotations made since the backup are lost and have to be redone.
- **Start a new network** with a new root key and `network_id`, and have every node join again with its invite. Nodes ignore cached state for another `network_id` or root.

## Errors

| Code | Meaning |
|------|---------|
| `BadVersion` | Unsupported protocol version |
| `WrongNetwork` | `network_id` doesn't match |
| `Unauthorized` | Bad proof or bad certificate |
| `NameTaken` | The name belongs to another key |
| `NotPrimary` | A new key must join at the root |
| `NotApproved` | The replica hasn't been approved on the root |
| `NoSuchService` | No service with that name |
| `Denied` | Revoked key, or not on the service's allowlist |
| `Protocol` | Malformed or unexpected message |

`BadVersion`, `WrongNetwork`, `Unauthorized`, `NameTaken` and `Denied` are fatal: retrying won't help without operator action.

## Administration

A running node listens on a Unix socket in its state directory: an anchor at `anchor/admin.sock`, a member at `run/<name>.sock`. The socket has mode 0600 and sits in a 0700 directory.
- **Request:** one line, one of:
  - on any node: `status`, `ping <node>`, `members`, `relays`, `invite`
  - on the root: `rotate`, `invite new [uses=<n>] [expires=<seconds>] [name=<node>] [tag=<tag>]...`, `invites`, `invites cancel <id>`, `revoke <name>`, `tag <node> [<tag>...]`, `approve <id>`, `relay add <url>`, `relay remove <url>`
- **Response:** `ok` followed by the output, or `error: <message>`.
