#!/usr/bin/env bash
# Manual smoke test against the configured public upstream DNS servers.
set -euo pipefail

BIN=${BIN:-./gooddns}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCRATCH_ROOT="${XDG_CACHE_HOME:-$HOME/.cache}/ai-scratch/build"
mkdir -p "$SCRATCH_ROOT"
CONF=$(mktemp "$SCRATCH_ROOT/gooddns-verify.XXXXXX.conf")
GOODDNS_PID=

cleanup() {
  if [[ -n "$GOODDNS_PID" ]]; then
    kill "$GOODDNS_PID" 2>/dev/null || true
    wait "$GOODDNS_PID" 2>/dev/null || true
  fi
  rm -f "$CONF"
}
trap cleanup EXIT

echo "Ensure the configured nftables table and sets exist before running this check."
echo "Example: nft add table inet gooddns"
echo "         nft add set inet gooddns cn_v4 { type ipv4_addr; }"
echo "         nft add set inet gooddns foreign_v4 { type ipv4_addr; }"

cat >"$CONF" <<EOF
bind 127.0.0.1:15353
bind-tcp 127.0.0.1:15353
server 223.5.5.5 -group cn
server 8.8.8.8 -group foreign
nftset cn #4:inet#gooddns#cn_v4
nftset foreign #4:inet#gooddns#foreign_v4
chnroute-file $ROOT/etc/china_ip_list.txt
log-level debug
EOF

"$BIN" -c "$CONF" &
GOODDNS_PID=$!
sleep 2

echo "== Query www.baidu.com =="
dig @127.0.0.1 -p 15353 www.baidu.com A +short || true

echo "== Query www.google.com =="
dig @127.0.0.1 -p 15353 www.google.com A +short || true

echo "== Configured nftables sets =="
sudo -n nft list set inet gooddns cn_v4 || true
sudo -n nft list set inet gooddns foreign_v4 || true
