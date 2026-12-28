#!/usr/bin/env bash
# The `wired` CLI end to end: new networks, limited invites, tags, config files, status,
# clean shutdown, backup and restore. All on loopback.
# Usage: tests/interop/cli.sh   (builds first; needs python3 and curl)
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cargo build -q --manifest-path "$root/Cargo.toml" --bin wired
W="$root/target/debug/wired"
work=$(mktemp -d)
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT
unset WIRED_INVITE WIRED_STATE_DIR WIRED_REPLICA_OF

fail() { echo "FAIL: $*"; for f in "$work"/*.log; do echo "--- $f"; tail -15 "$f"; done; exit 1; }
wait_for() { for _ in $(seq 100); do grep -q "$1" "$2" 2>/dev/null && return; sleep 0.1; done; fail "no '$1' in $2"; }
refuses() { local want=$1; shift; local out; out=$("$@" 2>&1) && fail "succeeded: $*"; [[ "$out" == *"$want"* ]] || fail "$* said: $out"; }
anchor=(anchor --name vps --port 0 --qad-port 0 --public-host 127.0.0.1)

refuses "holds no network" "$W" "${anchor[@]}" --state-dir "$work/vps"
"$W" "${anchor[@]}" --new --state-dir "$work/vps" --forward 127.0.0.1:0=web@laptop \
    >"$work/invite" 2>"$work/vps.log" & vps=$!; pids+=($vps)
wait_for "forwarding" "$work/vps.log"
refuses "already holds a network" "$W" "${anchor[@]}" --new --state-dir "$work/vps"
echo "ok  a new network has to be asked for"

admin() { "$W" "$@" --state-dir "$work/vps"; }
admin invite --for laptop --tag backend --expires 1h >"$work/laptop-invite"
[[ "$(admin invites)" == *"1 left"*"laptop"*"backend"* ]] || fail "invites: $(admin invites)"

cat >"$work/echo.py" <<'PY'
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = f"{self.headers.get('Wired-Node')} {self.headers.get('Wired-Tags')}".encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
print(s.server_port, flush=True)
s.serve_forever()
PY
python3 -I "$work/echo.py" >"$work/port" & pids+=($!)
wait_for . "$work/port"
cat >"$work/wired.toml" <<TOML
name = "laptop"
state_dir = "$work/laptop"
invite_file = "$work/laptop-invite"
[expose.web]
target = "127.0.0.1:$(cat "$work/port")"
allow = ["tag:edge"]
http_identity = true
TOML
"$W" run --config "$work/wired.toml" 2>"$work/laptop.log" & laptop=$!; pids+=($laptop)
wait_for "exposing" "$work/laptop.log"
refuses "already used" "$W" join --name laptop2 --state-dir "$work/x" --invite "$(cat "$work/laptop-invite")"
echo "ok  a limited invite and a config file"

url=http://$(sed -n 's/.*forwarding \([0-9.:]*\) .*/\1/p' "$work/vps.log")/
curl -sf -m 5 "$url" && fail "reached a service without the tag it wants"
admin tag vps edge ops >/dev/null
for _ in $(seq 50); do got=$(curl -sf -m 5 -H 'Wired-Node: root' "$url" || true); [[ -n "$got" ]] && break; sleep 0.1; done
[[ "$got" == "vps edge,ops" ]] || fail "the service saw: $got"
echo "ok  tags and caller identity"

"$W" status --state-dir "$work/laptop" >"$work/status.log"
grep -q "in session with vps" "$work/status.log" || fail status
[[ "$("$W" ping vps -c 1 --state-dir "$work/laptop")" == "vps: "*" ms"* ]] || fail ping
echo "ok  status and ping on a member"

admin backup "$work/backup"
[[ "$(stat -c %a "$work/backup" 2>/dev/null || stat -f %Lp "$work/backup")" == 600 ]] || fail "backup is not private"
refuses "File exists" "$W" backup "$work/backup" --state-dir "$work/vps"
for p in $laptop $vps; do
    kill -TERM "$p"; code=0; wait "$p" || code=$?
    [[ $code == 0 ]] || fail "exit code $code after SIGTERM"
done
grep -q "shutting down" "$work/vps.log" || fail "did not shut down cleanly"
echo "ok  SIGTERM shuts down cleanly"

"$W" restore - --state-dir "$work/restored" <"$work/backup" 2>"$work/restore.log"
refuses "already holds an anchor" "$W" restore "$work/backup" --state-dir "$work/restored"
"$W" "${anchor[@]}" --state-dir "$work/restored" >"$work/invite2" 2>"$work/restored.log" & pids+=($!)
wait_for wired1 "$work/invite2"
[[ "$("$W" members --state-dir "$work/restored")" == *laptop*backend* ]] || fail "lost members"
echo "ok  backup and restore"

printf 'name = "r"\nrole = "replica"\nstate_dir = "%s"\n' "$work/none" >"$work/replica.toml"
refuses "needs an invite" "$W" run --config "$work/replica.toml"
echo "ok  a replica never starts a network of its own"
