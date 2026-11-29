#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

project=wg-routing-test-$$
scratch=$(mktemp -d)
export ROUTING_TEST_PASSWORD=$(openssl rand -hex 24)
dc() { docker compose -p "$project" -f routing/compose.yml "$@"; }
cleanup() {
  if test "$?" -ne 0; then dc logs --tail=45 wg-easy router fixture >&2 || true; fi
  dc down -v --rmi local >/dev/null 2>&1 || true
  rm -rf "$scratch"
}
trap cleanup EXIT
dc up -d --build

address=$(dc port wg-easy 51821)
base=http://$address
for attempt in $(seq 1 40); do
  if curl -fsS "$base/api/auth/methods" >/dev/null 2>&1; then break; fi
  sleep 1
done

test "$(curl -s -o /dev/null -w '%{http_code}' "$base/api/admin/routing")" = 401
curl -fsS -c "$scratch/session" -H 'Content-Type: application/json' \
  -d "$(jq -nc --arg password "$ROUTING_TEST_PASSWORD" \
  '{username:"routing-admin",password:$password,remember:false}')" "$base/api/auth/password" >/dev/null
api() { curl -fsS -b "$scratch/session" -H 'Content-Type: application/json' "$@"; }

connect_fixture_peer() {
  api "$base/api/client/$2/configuration" > "$scratch/$1.conf"
  test "$(sed -n 's/^DNS[[:space:]]*=[[:space:]]*//p' "$scratch/$1.conf")" = 172.29.219.4
  awk '
    /^DNS[[:space:]]*=/ { next }
    { print }
    /^\[Interface\]$/ { print "Table = off" }
  ' "$scratch/$1.conf" | dc exec -T "$1" sh -ec '
    umask 077
    cat >/tmp/client.conf
    wg-quick up /tmp/client.conf
    ip route replace 198.18.0.0/15 dev client
    ip route replace 172.29.219.4/32 dev client
  '
}

for alias in client-a client-b; do
  id=$(api -d "$(jq -nc --arg name "$alias" '{name:$name,expiresAt:null}')" \
    "$base/api/client" | jq -er '.clientId')
  printf '%s\n' "$id" > "$scratch/$alias.id"
  connect_fixture_peer "$alias" "$id"
done

dc exec -T fs sh -ec '
  ip link add wg-by type wireguard
  ip addr add 10.215.99.2/30 dev wg-by
  umask 077
  wg genkey >/tmp/fs.key
  wg set wg-by listen-port 51920 private-key /tmp/fs.key
  ip link set wg-by up
  nft add table ip lab_nat
  nft "add chain ip lab_nat postrouting { type nat hook postrouting priority srcnat; }"
  nft add rule ip lab_nat postrouting iifname wg-by oifname eth0 masquerade
'
fs_public=$(dc exec -T fs wg show wg-by public-key)
dc exec -T wg-easy sh -ec '
  ip link add wg-by type wireguard
  ip addr add 10.215.99.1/30 dev wg-by
  umask 077
  wg genkey >/tmp/vps.key
  wg set wg-by private-key /tmp/vps.key peer "$1" allowed-ips 0.0.0.0/0 endpoint 172.29.219.3:51920
  ip link set wg-by up
' sh "$fs_public"
vps_public=$(dc exec -T wg-easy wg show wg-by public-key)
dc exec -T fs wg set wg-by peer "$vps_public" allowed-ips 10.215.99.1/32

a=$(cat "$scratch/client-a.id")
b=$(cat "$scratch/client-b.id")
jq -nc --argjson a "$a" --argjson b "$b" '
  def rule($kind;$value;$exit): {kind:$kind,value:$value,exit:$exit,network:"tcp",port:80};
  {groups:[
    {name:"Personal",clients:[$a],defaultExit:"NL",rules:[
      rule("domain";"exception.by";"NL"),
      rule("mask";"*.by";"BY"),
      rule("ip";"172.29.219.4/32";"BY")
    ]},
    {name:"Guest",clients:[$b],defaultExit:"NL",rules:[]}
  ]}' > "$scratch/policy.json"

apply_policy() {
  revision=$(api -X PUT -d @"$scratch/policy.json" "$base/api/admin/routing" | jq -er .revision)
  for attempt in $(seq 1 20); do
    state=$(api "$base/api/admin/routing" | jq -r --arg revision "$revision" \
      '.status | select(.revision == $revision) | .state')
    if test "$state" = applied; then return; fi
    if test "$state" = error; then break; fi
    sleep 1
  done
  api "$base/api/admin/routing" | jq '.status' >&2
  dc logs router >&2
  return 1
}

lookup() {
  dc exec -T "$1" dig +time=2 +tries=2 +short "$2" A @172.29.219.4 | grep -E '^[0-9.]+$' | tr -d '\r'
}
assert_exit() {
  address=$(lookup "$1" "$2")
  test -n "$address"
  seen=$(dc exec -T "$1" curl -fsS --max-time 6 --resolve "$2:80:$address" "http://$2/")
  if test "$seen" != "$3"; then
    printf '%s %s expected exit %s, got %s\n' "$1" "$2" "$3" "$seen" >&2
    dc logs router >&2
    return 1
  fi
  printf '%s %s -> %s\n' "$1" "$2" "$seen"
}
test "$(lookup client-b home.by)" = 172.29.219.4
apply_policy
assert_exit client-a home.by 172.29.219.3
assert_exit client-b home.by 172.29.219.2
assert_exit client-a exception.by 172.29.219.2
test "$(dc exec -T client-a curl -fsS --max-time 6 http://172.29.219.4/)" = 172.29.219.3

jq --arg pattern '(?i)^exception\.by$' '.groups[0].rules[0] |= (.kind = "regex" | .value = $pattern)' \
  "$scratch/policy.json" > "$scratch/regex.json"
mv "$scratch/regex.json" "$scratch/policy.json"
apply_policy
assert_exit client-a exception.by 172.29.219.2

jq '.groups[0].rules |= [.[1], .[0], .[2]]' "$scratch/policy.json" > "$scratch/reordered.json"
mv "$scratch/reordered.json" "$scratch/policy.json"
apply_policy
assert_exit client-a exception.by 172.29.219.3

# A rejected request must not displace the last applied policy on restart.
cp "$scratch/policy.json" "$scratch/valid.json"
jq '.groups[0].rules[0] |= (.kind = "regex" | .value = "(?<=a)b")' \
  "$scratch/valid.json" > "$scratch/policy.json"
if apply_policy >"$scratch/rejected.log" 2>&1; then
  printf 'Expected sing-box to reject the native regex\n' >&2
  exit 1
fi
dc restart router
for attempt in $(seq 1 10); do
  if test "$(dc exec -T client-a curl -fsS --max-time 2 http://172.29.219.4/ 2>/dev/null || true)" = 172.29.219.3; then
    break
  fi
  sleep 1
done
test "$(dc exec -T client-a curl -fsS --max-time 4 http://172.29.219.4/)" = 172.29.219.3
printf 'Rejected policy preserves forwarding across router restart\n'
cp "$scratch/valid.json" "$scratch/policy.json"
apply_policy

# A duplicate peer assignment is rejected and leaves the active policy intact.
jq --argjson peer "$a" '.groups[1].clients += [$peer]' "$scratch/policy.json" > "$scratch/duplicate.json"
test "$(curl -sS -b "$scratch/session" -H 'Content-Type: application/json'   -o /dev/null -w '%{http_code}' -X PUT -d @"$scratch/duplicate.json" "$base/api/admin/routing")" = 400
assert_exit client-a exception.by 172.29.219.3

# A deleted peer may have its address allocated again before the companion
# can accept a replacement request. The new, unassigned peer keeps default NL.
cp "$scratch/policy.json" "$scratch/before-reuse.json"
jq '.groups[1].rules += [{kind:"regex",value:"(?<=a)b",exit:"BY",network:"any",port:null}]' \
  "$scratch/before-reuse.json" > "$scratch/policy.json"
if apply_policy >"$scratch/rejected.log" 2>&1; then
  printf 'Expected invalid replacement policy\n' >&2
  exit 1
fi
peer_ip() {
  dc exec -T client-a ip -4 -o address show dev client | awk '{print $4}'
}
old_ip=$(peer_ip)
api -X DELETE "$base/api/client/$a" >/dev/null
replacement=$(api -d '{"name":"replacement","expiresAt":null}' "$base/api/client" | jq -er .clientId)
dc exec -T client-a wg-quick down /tmp/client.conf
connect_fixture_peer client-a "$replacement"
test "$(peer_ip)" = "$old_ip"
test "$(dc exec -T client-a curl -fsS --max-time 6 http://172.29.219.4/)" = 172.29.219.2
printf 'Reallocated client IP does not inherit a former routing group\n'

jq --argjson replacement "$replacement" '.groups[0].clients = [$replacement] | .groups[1].clients = []' \
  "$scratch/before-reuse.json" > "$scratch/unassigned.json"
mv "$scratch/unassigned.json" "$scratch/policy.json"
apply_policy

dc stop router
if dc exec -T client-a curl -fsS --max-time 3 http://172.29.219.4/; then
  printf '\nAssigned traffic escaped without the router\n' >&2
  exit 1
fi

test "$(dc exec -T client-b curl -fsS --max-time 5 http://172.29.219.4/)" = 172.29.219.2
test "$(lookup client-b home.by)" = 172.29.219.4

# Replacing the network namespace destroys its nftables rules. The app must
# install its ingress guard before the new WireGuard interface comes up.
dc rm -f router
dc up -d --no-deps --force-recreate wg-easy
for attempt in $(seq 1 20); do
  if dc exec -T wg-easy wg show wg0 listen-port >/dev/null 2>&1; then break; fi
  sleep 1
done
for alias in client-a client-b; do
  dc exec -T "$alias" sh -ec '
    wg-quick down /tmp/client.conf
    wg-quick up /tmp/client.conf
    ip route replace 172.29.219.4/32 dev client
  '
done
test "$(dc exec -T client-b curl -fsS --max-time 6 http://172.29.219.4/)" = 172.29.219.2
if dc exec -T client-a curl -fsS --max-time 3 http://172.29.219.4/; then
  printf '\nAssigned traffic escaped from the new namespace without the router\n' >&2
  exit 1
fi
printf 'Recreated WireGuard interface preserves the assigned-peer guard\n'

printf 'Routing smoke test passed\n'
