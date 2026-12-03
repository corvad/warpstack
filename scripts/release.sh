#!/bin/sh
set -eu

CLUSTER=${CLUSTER:-deploy/as401144}
NODES=${NODES:-$CLUSTER/nodes.local}
CANARY=${CANARY:-}
BIN=${BIN:-bin/corticald-linux-amd64}
SECRETS=${SECRETS-secrets.local}
KEY=${KEY:-$CLUSTER/release.key}
WAIT=${WAIT:-600s}
SSH_OPTS="-o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=15"

for f in "$BIN" "$KEY" "$CLUSTER/cluster.txtpb"; do
  [ -f "$f" ] || { echo "release: missing $f" >&2; exit 1; }
done
if [ -n "$CANARY" ]; then
  canary=$CANARY
else
  [ -f "$NODES" ] || { echo "release: missing $NODES (or set CANARY)" >&2; exit 1; }
  canary=$(awk '!/^#/ && NF {print $1; exit}' "$NODES")
fi
[ -n "$canary" ] || { echo "release: no canary node" >&2; exit 1; }

secrets_flag=""
if [ -n "$SECRETS" ] && [ -f "$SECRETS" ]; then
  secrets_flag="--secrets $SECRETS"
fi

out=$(mktemp -d "${TMPDIR:-/tmp}/warpstack-release.XXXXXX")
trap 'rm -rf "$out"' EXIT
# shellcheck disable=SC2086
version=$(go run ./cmd/corticald release build --cluster "$CLUSTER" $secrets_flag --binary "$BIN" --key "$KEY" --out "$out")
echo "release $version, $(wc -c < "$out/release.tar.gz" | tr -d ' ') bytes, canary $canary"

scp $SSH_OPTS -q "$out/release.tar.gz" "$out/release.sig" "root@$canary:/root/warpstack/"
if ! ssh $SSH_OPTS "root@$canary" 'corticald release apply --hold /root/warpstack/release.tar.gz /root/warpstack/release.sig; rc=$?; rm -f /root/warpstack/release.tar.gz /root/warpstack/release.sig; exit $rc' </dev/null; then
  echo "the canary did not accept release $version; no other node has it" >&2
  exit 1
fi

fail() {
  echo "$1" >&2
  echo "release $version stays on the canary only; fix the problem and run make release again" >&2
  exit 1
}
for dir in "$CLUSTER"/www/*/; do
  [ -f "${dir}index.html" ] || continue
  host=$(basename "$dir")
  if [ -f "$CLUSTER/tls/$host/fullchain.pem" ]; then
    code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' --resolve "$host:443:$canary" "https://$host/" </dev/null) || true
    want=200
  else
    code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' -H "Host: $host" "http://$canary/" </dev/null) || true
    want="200 or 308"
  fi
  case " $want " in
    *" $code "*) ;;
    *) fail "https://$host/ answers $code on the canary, want $want" ;;
  esac
done
zone=$(basename "$(ls "$CLUSTER"/zones/*.zone | head -1)" .zone)
if ! dig +short +time=3 +tries=2 "@$canary" "$zone" SOA </dev/null | grep -q .; then
  fail "no DNS answer from the canary for $zone"
fi
echo "canary ok, promoting"

ssh $SSH_OPTS "root@$canary" 'corticald release promote' </dev/null
ssh $SSH_OPTS "root@$canary" "corticald release status --wait $WAIT" </dev/null
