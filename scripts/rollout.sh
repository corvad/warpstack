#!/bin/sh
set -u

CLUSTER=${CLUSTER:-deploy/as401144}
NODES=${NODES:-$CLUSTER/nodes.local}
BIN=${BIN:-bin/corticald-linux-amd64}
SECRETS=${SECRETS:-secrets.local}
PARALLEL=${PARALLEL:-6}
UPLOAD_TIMEOUT=${UPLOAD_TIMEOUT:-90}
SSH_OPTS="-o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=15 -o ControlMaster=auto -o ControlPath=/tmp/wsr-%C -o ControlPersist=120"

for f in "$NODES" "$BIN" "$SECRETS" "$CLUSTER/cluster.txtpb"; do
  [ -f "$f" ] || { echo "rollout: missing $f" >&2; exit 1; }
done
[ -d "$CLUSTER/www" ] || { echo "rollout: missing $CLUSTER/www" >&2; exit 1; }

LOCAL_SHA=$(shasum -a 256 "$BIN" | cut -d' ' -f1)
MESH=0
if grep -q '^mesh *{' "$CLUSTER/cluster.txtpb"; then MESH=1; fi
ZONE=$(basename "$(ls "$CLUSTER"/zones/*.zone | head -1)" .zone)
LOGS=$(mktemp -d "${TMPDIR:-/tmp}/warpstack-rollout.XXXXXX")
START=$(date +%s)
exec 3>&1

deploy_node() {
  ip=$1
  hint=$2
  canary=$3
  r() { ssh $SSH_OPTS "root@$ip" "$@" </dev/null; }

  info=$(r 'echo "sha=$(sha256sum /usr/local/bin/corticald 2>/dev/null | cut -d" " -f1)"; echo "provider=$(sed -n "s/^provider: *\"\(.*\)\"$/\1/p" /etc/warpstack/node.txtpb 2>/dev/null)"; echo "name=$(hostname -s)"; mkdir -p /root/warpstack/zones; rm -f /root/warpstack/zones/*.zone; rm -rf /root/warpstack/www /root/warpstack/tls') || return 1
  sha=$(printf '%s\n' "$info" | sed -n 's/^sha=//p')
  name=$(printf '%s\n' "$info" | sed -n 's/^name=//p')
  provider=${hint:-$(printf '%s\n' "$info" | sed -n 's/^provider=//p')}
  echo "$name" > "$LOGS/$ip.name"
  echo "$provider" > "$LOGS/$ip.provider"
  if [ -z "$provider" ]; then
    echo "no provider known for $ip; add it as the second column in $NODES"
    return 1
  fi

  if [ "$sha" = "$LOCAL_SHA" ]; then
    joinbin=/usr/local/bin/corticald
    echo unchanged > "$LOGS/$ip.how"
  else
    joinbin=/root/warpstack/corticald
    if perl -e 'alarm shift; exec @ARGV or exit 127' "$UPLOAD_TIMEOUT" scp $SSH_OPTS -q -C "$BIN" "root@$ip:$joinbin" </dev/null; then
      echo uploaded > "$LOGS/$ip.how"
    elif [ -n "$canary" ]; then
      echo "direct upload failed or stalled, pulling the binary from $canary"
      pub=$(r 'rm -f /root/.ssh/ws-relay /root/.ssh/ws-relay.pub; ssh-keygen -q -t ed25519 -N "" -C ws-relay -f /root/.ssh/ws-relay && cat /root/.ssh/ws-relay.pub') || return 1
      printf 'restrict,command="cat /usr/local/bin/corticald" %s\n' "$pub" | ssh $SSH_OPTS "root@$canary" 'cat >> /root/.ssh/authorized_keys' || return 1
      r "ssh -i /root/.ssh/ws-relay -o StrictHostKeyChecking=accept-new -o BatchMode=yes root@$canary > $joinbin; rc=\$?; rm -f /root/.ssh/ws-relay /root/.ssh/ws-relay.pub; exit \$rc" || return 1
      echo relayed > "$LOGS/$ip.how"
    else
      echo "upload to the canary failed"
      return 1
    fi
    got=$(r "sha256sum $joinbin | cut -d' ' -f1") || return 1
    if [ "$got" != "$LOCAL_SHA" ]; then
      echo "checksum mismatch on $ip: got $got, want $LOCAL_SHA"
      return 1
    fi
    r "chmod +x $joinbin" || return 1
  fi

  scp $SSH_OPTS -q "$CLUSTER/cluster.txtpb" "root@$ip:/root/warpstack/" </dev/null || return 1
  scp $SSH_OPTS -q "$CLUSTER"/zones/*.zone "root@$ip:/root/warpstack/zones/" </dev/null || return 1
  scp $SSH_OPTS -q -r "$CLUSTER/www" "root@$ip:/root/warpstack/" </dev/null || return 1
  tls=
  if [ -d "$CLUSTER/tls" ]; then
    scp $SSH_OPTS -q -r "$CLUSTER/tls" "root@$ip:/root/warpstack/" </dev/null || return 1
    tls="--tls /root/warpstack/tls"
  fi
  mesh=
  if [ "$MESH" = 1 ] && [ -f "$CLUSTER/mesh.local" ]; then
    scp $SSH_OPTS -q "$CLUSTER/mesh.local" "root@$ip:/root/warpstack/mesh.local" </dev/null || return 1
    mesh="--mesh /root/warpstack/mesh.local"
  fi
  ssh $SSH_OPTS "root@$ip" "$joinbin join --config /root/warpstack/cluster.txtpb --provider $provider --zones /root/warpstack/zones --www /root/warpstack/www $tls $mesh; rc=\$?; rm -rf /root/warpstack/tls; exit \$rc" < "$SECRETS" || return 1

  sleep 5
  r 'for u in warpstack-bgpd warpstack-dnsd warpstack-httpd warpstack-ntpd warpstack-gossip warpstack-apply.path warpstack-certs.path warpstack-certs.timer corticald; do systemctl is-active --quiet $u || { echo "$u is not active"; exit 1; }; done' || return 1
  code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' "http://$ip/" </dev/null)
  if [ "$code" = 000 ] || [ -z "$code" ]; then
    echo "no HTTP answer from $ip"
    return 1
  fi
  check_sites "$ip" || return 1
  if ! dig +short +time=3 +tries=2 "@$ip" "$ZONE" SOA </dev/null | grep -q .; then
    echo "no DNS answer from $ip for $ZONE"
    return 1
  fi
  r 'n=0; until /usr/local/bin/corticald ntpcheck; do n=$((n + 1)); [ $n -lt 12 ] || exit 1; sleep 5; done' || return 1
  if [ -n "$canary" ]; then
    ssh $SSH_OPTS "root@$canary" "/usr/local/bin/corticald ntpcheck $ip" </dev/null || return 1
  fi
  if [ "$MESH" = 1 ]; then
    r '/usr/local/bin/corticald mesh key' > "$LOGS/$ip.meshkey" || return 1
  fi
}

each_node() {
  fn=$1
  shift
  failed=
  while [ $# -gt 0 ]; do
    jobs=
    n=0
    while [ $# -gt 0 ] && [ "$n" -lt "$PARALLEL" ]; do
      "$fn" "$1" &
      jobs="$jobs $!:$1"
      shift
      n=$((n + 1))
    done
    for job in $jobs; do
      wait "${job%%:*}" || failed="$failed ${job#*:}"
    done
  done
  [ -z "$failed" ]
}

report_failed() {
  echo "$1:$failed"
  for ip in $failed; do
    echo "== $ip"
    tail -8 "$LOGS/$ip.log"
  done
  exit 1
}

mesh_join() {
  (
    scp $SSH_OPTS -q "$CLUSTER/mesh.local" "root@$1:/root/warpstack/mesh.local" </dev/null || exit 1
    ssh $SSH_OPTS "root@$1" "/usr/local/bin/corticald join --config /root/warpstack/cluster.txtpb --provider $(cat "$LOGS/$1.provider") --zones /root/warpstack/zones --www /root/warpstack/www --mesh /root/warpstack/mesh.local" < "$SECRETS"
  ) >> "$LOGS/$1.log" 2>&1
}

mesh_check() {
  if ssh $SSH_OPTS "root@$1" "/usr/local/bin/corticald mesh check --wait 90s --peers $((NODE_COUNT - 1))" </dev/null >> "$LOGS/$1.log" 2>&1 && check_sites "$1" >> "$LOGS/$1.log" 2>&1; then
    result=ok
  else
    result=FAIL
  fi
  printf '%-4s %-5s %-16s mesh\n' "$result" "$(cat "$LOGS/$1.name" 2>/dev/null)" "$1" >&3
  [ "$result" = ok ]
}

check_sites() {
  for dir in "$CLUSTER"/www/*/; do
    [ -f "${dir}index.html" ] || continue
    host=$(basename "$dir")
    if [ -f "$CLUSTER/tls/$host/fullchain.pem" ]; then
      code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' --resolve "$host:443:$1" "https://$host/" </dev/null)
      want=200
    else
      code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' -H "Host: $host" "http://$1/" </dev/null)
      want="200 or 308"
    fi
    case " $want " in
      *" $code "*) ;;
      *) echo "https://$host/ answers $code on $1, want $want"; return 1 ;;
    esac
  done
}

run_node() {
  began=$(date +%s)
  if (deploy_node "$1" "$2" "$3") > "$LOGS/$1.log" 2>&1; then
    result=ok
  else
    result=FAIL
  fi
  took=$(($(date +%s) - began))
  printf '%-4s %-5s %-16s %-10s %3ss\n' "$result" "$(cat "$LOGS/$1.name" 2>/dev/null)" "$1" "$(cat "$LOGS/$1.how" 2>/dev/null)" "$took" >&3
  [ "$result" = ok ]
}

canary=
canary_hint=
rest=
while read -r ip hint _; do
  case $ip in ''|'#'*) continue ;; esac
  if [ -z "$canary" ]; then
    canary=$ip
    canary_hint=$hint
  else
    rest="$rest $ip:$hint"
  fi
done < "$NODES"
[ -n "$canary" ] || { echo "rollout: no nodes in $NODES" >&2; exit 1; }

echo "binary $LOCAL_SHA"
echo "canary first, then $(echo $rest | wc -w | tr -d ' ') nodes, $PARALLEL at a time; logs in $LOGS"
if ! run_node "$canary" "$canary_hint" ""; then
  echo "canary failed, nothing else was touched:"
  tail -15 "$LOGS/$canary.log"
  exit 1
fi

failed=
set -- $rest
while [ $# -gt 0 ]; do
  jobs=
  n=0
  while [ $# -gt 0 ] && [ "$n" -lt "$PARALLEL" ]; do
    ip=${1%%:*}
    hint=${1#*:}
    shift
    run_node "$ip" "$hint" "$canary" &
    jobs="$jobs $!:$ip"
    n=$((n + 1))
  done
  for job in $jobs; do
    wait "${job%%:*}" || failed="$failed ${job#*:}"
  done
done

ssh $SSH_OPTS "root@$canary" "sed -i '/ ws-relay\$/d' /root/.ssh/authorized_keys" </dev/null

took=$(($(date +%s) - START))
if [ -n "$failed" ]; then
  echo "failed after ${took}s:$failed"
  for ip in $failed; do
    echo "== $ip"
    tail -8 "$LOGS/$ip.log"
  done
  exit 1
fi
if [ "$MESH" = 1 ]; then
  all=$canary
  for entry in $rest; do
    all="$all ${entry%%:*}"
  done
  NODE_COUNT=$(echo $all | wc -w | tr -d ' ')
  : > "$LOGS/mesh.local"
  for ip in $all; do
    printf '%s %s %s\n' "$(cat "$LOGS/$ip.name")" "$ip" "$(cat "$LOGS/$ip.meshkey")" >> "$LOGS/mesh.local"
  done
  if ! cmp -s "$LOGS/mesh.local" "$CLUSTER/mesh.local"; then
    cp "$LOGS/mesh.local" "$CLUSTER/mesh.local"
    echo "mesh membership changed, pushing it to all $NODE_COUNT nodes"
    each_node mesh_join $all || report_failed "mesh update failed"
  fi
  each_node mesh_check $all || report_failed "mesh check failed"
  took=$(($(date +%s) - START))
fi
echo "all nodes ok in ${took}s"
