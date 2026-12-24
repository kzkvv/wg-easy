#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

project=wg-routing-test-$$
scratch=$(mktemp -d)
ROUTING_TEST_PASSWORD=$(openssl rand -hex 24)
export ROUTING_TEST_PASSWORD
dc() { docker compose --env-file /dev/null -p "$project" -f routing/compose.yml "$@"; }
cleanup() {
  if test "$?" -ne 0; then
    dc ps -a >&2 || true
    dc logs --tail=45 router fixture >&2 || true
  fi
  dc down -v --rmi local >/dev/null 2>&1 || true
  rm -rf "$scratch"
}
trap cleanup EXIT
lab=$(dc config --format json | jq -er '[
  .services.fixture.networks.lab.ipv4_address,
  .services."wg-easy".networks.lab.ipv4_address,
  .services.fs.networks.lab.ipv4_address
] | join(" ")')
read -r fixture_ip nl_ip by_ip <<EOF
$lab
EOF
fixture_url="http://$fixture_ip"
fixture_cidr="${fixture_ip%.*}.0/28"
dc up -d --build
app_image=$(dc images -q wg-easy)
router_image=$(dc images -q router)

address=$(dc port wg-easy 51821)
base=http://$address
for attempt in $(seq 1 40); do
  if curl -fsS --max-time 2 "$base/api/auth/methods" >/dev/null 2>&1; then break; fi
  sleep 1
done

test "$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' "$base/api/admin/routing")" = 401
jq -nc '{username:"routing-admin",password:env.ROUTING_TEST_PASSWORD,remember:false}' |
  curl -fsS --max-time 10 -c "$scratch/session" -H 'Content-Type: application/json' \
    --data-binary @- "$base/api/auth/password" >/dev/null
api() { curl -fsS --max-time 45 -b "$scratch/session" -H 'Content-Type: application/json' "$@"; }
http_status() {
  curl -sS --max-time 10 -b "$scratch/session" -H 'Content-Type: application/json' \
    -o /dev/null -w '%{http_code}' "$@"
}

connect_fixture_peer() {
  api "$base/api/client/$2/configuration" > "$scratch/$1.conf"
  test "$(sed -n 's/^DNS[[:space:]]*=[[:space:]]*//p' "$scratch/$1.conf")" = "$fixture_ip"
  awk '
    /^DNS[[:space:]]*=/ { next }
    { print }
    /^\[Interface\]$/ { print "Table = off" }
  ' "$scratch/$1.conf" | dc exec -T "$1" sh -ec '
    umask 077
    cat >/tmp/client.conf
    wg-quick up /tmp/client.conf
    ip route replace 198.18.0.0/15 dev client
    ip route replace "$1/32" dev client
  ' sh "$fixture_ip"
}

for alias in client-a client-b; do
  id=$(api -d "$(jq -nc --arg name "$alias" '{name:$name,expiresAt:null}')" \
    "$base/api/client" | jq -er '.clientId')
  printf '%s\n' "$id" > "$scratch/$alias.id"
  connect_fixture_peer "$alias" "$id"
done

connect_by_exit() {
  dc exec -T fs sh -ec '
    ip link del wg-by 2>/dev/null || true
    nft destroy table ip lab_nat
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
    wg set wg-by private-key /tmp/vps.key peer "$1" allowed-ips 0.0.0.0/0 endpoint "$2:51920"
    ip link set wg-by up
  ' sh "$fs_public" "$by_ip"
  vps_public=$(dc exec -T wg-easy wg show wg-by public-key)
  dc exec -T fs wg set wg-by peer "$vps_public" allowed-ips 10.215.99.1/32
}
a=$(cat "$scratch/client-a.id")
b=$(cat "$scratch/client-b.id")
jq -nc --argjson a "$a" --argjson b "$b" --arg cidr "$fixture_cidr" '
  def rule($kind;$value;$exit): {kind:$kind,value:$value,exit:$exit,network:"tcp",port:80};
  {groups:[
    {name:"Personal",clients:[$a],defaultExit:"NL",rules:[
      rule("domain";"exception.by";"NL"),
      rule("mask";"*.by";"BY"),
      rule("suffix";"suffix.test";"NL"),
      rule("ip";$cidr;"BY")
    ]},
    {name:"Guest",clients:[$b],defaultExit:"NL",rules:[]}
  ]}' > "$scratch/policy.json"

wait_policy() {
  expected=${1:-applied}
  for attempt in $(seq 1 20); do
    state=$(api "$base/api/admin/routing" | jq -r --arg revision "$revision" '
      .status | select(.revision == $revision) | .state')
    if test "$state" = "$expected"; then return; fi
    sleep 1
  done
  api "$base/api/admin/routing" | jq '.status' >&2
  dc logs --tail=30 router >&2
  return 1
}

apply_policy() {
  revision=$(api -X PUT -d @"$scratch/policy.json" "$base/api/admin/routing" | jq -er .revision)
  wait_policy "${1:-applied}"
}

lookup() {
  dc exec -T "$1" dig +time=2 +tries=2 +short "$2" A "@${3:-$fixture_ip}" | grep -E '^[0-9.]+$' | tr -d '\r'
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
restart_gateway() {
  dc stop router
  docker restart -t 2 "$(dc ps -q wg-easy)" >/dev/null
  base=http://$(dc port wg-easy 51821)
  for attempt in $(seq 1 15); do
    if curl -fsS --max-time 1 "$base/api/auth/methods" >/dev/null 2>&1 &&
      dc exec -T wg-easy wg show wg0 listen-port >/dev/null 2>&1; then break; fi
    sleep 1
  done
  curl -fsS --max-time 2 "$base/api/auth/methods" >/dev/null
  dc exec -T wg-easy wg show wg0 listen-port >/dev/null
  connect_by_exit
  dc up -d --no-deps --force-recreate router
}

test "$(lookup client-b home.by)" = "$fixture_ip"
# The same group and destination switch exits only when its fallback changes.
mv "$scratch/policy.json" "$scratch/ranked-policy.json"
jq '.groups[0].rules = []' "$scratch/ranked-policy.json" >"$scratch/policy.json"
apply_policy
assert_exit client-a home.by "$nl_ip"
connect_by_exit
jq '.groups[0].defaultExit = "BY"' "$scratch/policy.json" >"$scratch/by-policy.json"
mv "$scratch/by-policy.json" "$scratch/policy.json"
apply_policy
assert_exit client-a home.by "$by_ip"
printf 'Default exit follows the assigned group\n'
dc exec -T wg-easy ip link del wg-by
wait_policy error
for sequence in 1 2 3; do
  name=Draft-$sequence
  jq --arg name "$name" '.groups += [{name:$name,clients:[],defaultExit:"NL",rules:[]}]' "$scratch/policy.json" >"$scratch/renamed.json"
  test "$(api -X PUT -d @"$scratch/renamed.json" "$base/api/admin/routing" | jq -er .revision)" = "$revision"
  for attempt in $(seq 1 30); do
    if dc exec -T router cat /policy/applied.json |
      jq -e --arg name "$name" '.policy.groups | any(.name == $name)' >/dev/null; then
      break
    fi
    sleep 0.1
  done
  dc exec -T router cat /policy/applied.json |
    jq -e --arg name "$name" '.policy.groups | any(.name == $name)' >/dev/null
  api "$base/api/admin/routing" | jq -e '.status.state == "error"' >/dev/null
done
printf 'Document-only saves preserve BY outage status\n'
connect_by_exit
wait_policy
assert_exit client-a home.by "$by_ip"
printf 'The BY exit recovers when its interface is recreated\n'

# Simulate a persistent startup quarantine. Repairing an inactive group has
# to release it, although the compiled revision does not change.
quarantine=$(dc exec -T router node -e "console.log(require('node:crypto').createHash('sha256').update('wg-easy oversized routing policy quarantine').digest('hex'))")
dc exec -T wg-easy nft -f - <<NFT
destroy table inet wg_easy_access_pending
table inet wg_easy_access_pending {
  set blocked4 { type ipv4_addr; flags interval; elements = { 0.0.0.0/0 }; }
  chain pending_$quarantine { type filter hook prerouting priority mangle - 6; policy accept;
    iifname "wg0" ip saddr @blocked4 drop
  }
}
NFT
if dc exec -T client-a curl -fsS --max-time 2 "$fixture_url/" >/dev/null 2>&1; then
  printf 'The startup guard did not block the affected peer\n' >&2
  exit 1
fi
before_repair=$revision
apply_policy
test "$revision" = "$before_repair"
assert_exit client-a home.by "$by_ip"
printf 'A document-only repair releases the startup guard after activation\n'


# The applied snapshot remains authoritative while the desired file is absent.
dc exec -T router mv /policy/request.json /policy/request.saved
dc exec -T wg-easy ip link set wg-by down
wait_policy error
dc exec -T wg-easy ip link set wg-by up
wait_policy
assert_exit client-a home.by "$by_ip"
dc stop router
dc exec -T wg-easy ip link set wg-by down
dc start router
wait_policy error
dc exec -T wg-easy ip link set wg-by up
wait_policy
assert_exit client-a home.by "$by_ip"
dc exec -T router mv /policy/request.saved /policy/request.json
printf 'BY readiness follows the applied revision with no desired request\n'

mv "$scratch/ranked-policy.json" "$scratch/policy.json"
apply_policy

api "$base/api/client/$b" > "$scratch/guest-source.json"
jq '.serverAllowedIps = ["10.219.77.4/32"]' "$scratch/guest-source.json" > "$scratch/guest-with-lan.json"
api -d @"$scratch/guest-with-lan.json" "$base/api/client/$b" >/dev/null
test "$(http_status -d '{"name":"Conflicting allocation","expiresAt":null}' "$base/api/client")" = 409
test "$(http_status -d '{"ipv4Cidr":"10.219.77.0/25","ipv6Cidr":"fd8d:219:77::/64"}' \
  "$base/api/admin/interface/cidr")" = 409
api "$base/api/admin/routing" | jq -e '(.clients | length) == 2' >/dev/null
api "$base/api/client/$a" | jq -e '.ipv4Address == "10.219.77.2"' >/dev/null
api "$base/api/client/$b" | jq -e '.ipv4Address == "10.219.77.3"' >/dev/null
api -d @"$scratch/guest-source.json" "$base/api/client/$b" >/dev/null
apply_policy
printf 'Automatic address allocation rejects overlapping routed sources before commit\n'
assert_exit client-a home.by "$by_ip"
assert_exit client-b home.by "$nl_ip"
assert_exit client-a exception.by "$nl_ip"
assert_exit client-a deep.suffix.test "$nl_ip"
assert_exit client-a ip-match.test "$by_ip"
test "$(dc exec -T client-a curl -fsS --max-time 6 "$fixture_url/")" = "$by_ip"
test "$(dc exec -T client-a curl -fsS --max-time 6 "$fixture_url:8080/")" = "$nl_ip"
test "$(printf 'probe\n' | dc exec -T client-a nc -u -w 3 "$fixture_ip" 80)" = "$nl_ip"
printf 'TCP port and protocol constraints leave unmatched traffic on NL\n'

# Access policy is separate from BY/NL, and must be enforced on local and
# forwarded packets as well as all addresses returned to the transparent proxy.
put_access() {
  revision=$(api -X PUT -d "$2" "$base/api/admin/routing/access/$1" | jq -er .revision)
  wait_policy
}
assert_blocked() {
  if dc exec -T "$1" curl -fsS --max-time 2 "$2" >/dev/null 2>&1; then
    printf '%s unexpectedly accessed %s\n' "$1" "$2" >&2
    return 1
  fi
}
assert_peer_blocked() {
  if dc exec -T client-a ping -c 1 -W 2 10.219.77.3 >/dev/null; then
    printf 'Client A unexpectedly reached the other WireGuard peer\n' >&2
    return 1
  fi
}
assert_dns_denied() {
  dns_result=$(dc exec -T "$1" dig +time=2 +tries=1 +noall +comments "$2" A "@$fixture_ip")
  if ! printf '%s\n' "$dns_result" | grep -q 'status: REFUSED'; then
    printf '%s %s expected REFUSED, got %s\n' "$1" "$2" "$dns_result" >&2
    return 1
  fi
}
assert_domain_blocked() {
  destination=$(lookup "$1" "$2" "${3:-$fixture_ip}")
  test -n "$destination"
  if dc exec -T "$1" curl -fsS --max-time 2 --resolve "$2:80:$destination" "http://$2/" >/dev/null 2>&1; then
    printf '%s unexpectedly accessed %s\n' "$1" "$2" >&2
    return 1
  fi
}
body=$(jq -nc --arg cidr "$fixture_cidr" '
  {deny:["10.219.77.0/24","deny.by"],allow:[$cidr,"allow.by","10.219.77.1"]}
')
test "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H 'Content-Type: application/json' \
  -d "$body" "$base/api/admin/routing/access/$a")" = 401
test "$(http_status -X PUT -d '{"deny":["256.1.1.1","https://example.test"],"allow":[]}' \
  "$base/api/admin/routing/access/$a")" = 400
dc exec -T client-a ip route replace 10.219.77.0/24 dev client
dc exec -T client-b ip route replace 10.219.77.0/24 dev client
dc exec -T client-b ping -c 1 -W 2 10.219.77.2 >/dev/null
put_access "$a" "$body"
# Direct address access to the gateway is blocked even when explicitly allowed.
assert_blocked client-a http://10.219.77.1:51821/api/auth/methods
assert_peer_blocked
dc exec -T client-b curl -fsS --max-time 3 http://10.219.77.1:51821/api/auth/methods | jq -e . >/dev/null
assert_exit client-a allow.by "$by_ip"
assert_dns_denied client-a deny.by
assert_domain_blocked client-a mixed.by
put_access "$a" "$(jq -nc --arg ip "$fixture_ip" '{deny:[$ip],allow:["allow.by"]}')"
# This test deliberately denies the fixture address, which also runs upstream
# DNS. Query the gateway instead so an intercepted name still reaches the ACL.
assert_domain_blocked client-a allow.by 10.219.77.1
assert_blocked client-a "$fixture_url/"
put_access "$a" '{"deny":["deny.by"],"allow":["allow.by"]}'
assert_exit client-a allow.by "$by_ip"
assert_blocked client-a "$fixture_url/"
assert_dns_denied client-a unknown.by
put_access "$a" '{"deny":[],"allow":[]}'
assert_exit client-a home.by "$by_ip"
cp "$scratch/policy.json" "$scratch/before-ungrouped-access.json"
printf '{"groups":[]}\n' >"$scratch/policy.json"
apply_policy
put_access "$a" '{"deny":["10.219.77.0/24","deny.by"],"allow":[]}'
test "$(dc exec -T client-a curl -fsS --max-time 6 "$fixture_url/")" = "$nl_ip"
assert_peer_blocked
assert_exit client-a allow.by "$nl_ip"
assert_dns_denied client-a deny.by

# Emulate the sidecar stopping after committing applied.json but before
# removing the pending guard. A newer group edit must adopt that guard.
dc stop router
dc exec -T wg-easy nft -f - <<NFT
destroy table inet wg_easy_access_pending
table inet wg_easy_access_pending {
  set blocked4 { type ipv4_addr; flags interval; elements = { 10.219.77.2 }; }
  chain pending_$revision { type filter hook prerouting priority mangle - 6; policy accept;
    iifname "wg0" ip saddr @blocked4 drop
  }
}
NFT
assert_blocked client-a "$fixture_url/"
jq --argjson peer "$b" '
  .groups = [{name:"Control",clients:[$peer],defaultExit:"NL",rules:[]}]
' "$scratch/policy.json" >"$scratch/superseding.json"
mv "$scratch/superseding.json" "$scratch/policy.json"
superseding=$(api -X PUT -d @"$scratch/policy.json" "$base/api/admin/routing" | jq -er .revision)
test "$superseding" != "$revision"
dc exec -T wg-easy nft list chain inet wg_easy_access_pending "pending_$superseding" >/dev/null
dc start router
revision=$superseding
wait_policy
test "$(dc exec -T client-a curl -fsS --max-time 6 "$fixture_url/")" = "$nl_ip"
assert_peer_blocked

# A rejected routing change for B must not strand A's already enforced ACL
# when the app and routing namespace are restarted.
cp "$scratch/policy.json" "$scratch/before-unrelated-error.json"
jq '.groups[0].rules += [{kind:"regex", value:"(?<=a)b", exit:"NL", network:"any", port:null}]' \
  "$scratch/before-unrelated-error.json" > "$scratch/policy.json"
apply_policy error
restart_gateway
for alias in client-a client-b; do
  dc exec -T "$alias" wg-quick down /tmp/client.conf
done
connect_fixture_peer client-a "$a"
connect_fixture_peer client-b "$b"
wait_policy error
test "$(dc exec -T client-a curl -fsS --max-time 6 "$fixture_url/")" = "$nl_ip"
dc exec -T client-a ip route replace 10.219.77.0/24 dev client
assert_blocked client-a http://10.219.77.1:51821/api/auth/methods
mv "$scratch/before-unrelated-error.json" "$scratch/policy.json"
apply_policy
printf 'The restored ACL remains enforced after an unrelated rejected route and gateway restart\n'
put_access "$a" '{"deny":[],"allow":[]}'
mv "$scratch/before-ungrouped-access.json" "$scratch/policy.json"
apply_policy
printf 'Destination lists protect gateway, peer and proxy traffic with or without a routing group\n'

# A policy read failure must not prevent restarting the last applied proxy.
for fault in missing malformed; do
  dc exec -T router sh -ec '
    mv /policy/request.json /policy/request.saved
    if test "$1" = malformed; then
      printf "{\n" > /policy/request.json
    fi
    kill -KILL "$(pidof sing-box)"
  ' sh "$fault"
  for attempt in $(seq 1 8); do
    seen=$(dc exec -T client-a curl -fsS --max-time 2 "$fixture_url/" 2>/dev/null || true)
    if test "$seen" = "$by_ip"; then break; fi
    test -z "$seen"
    sleep 1
  done
  if test "$seen" != "$by_ip"; then
    printf 'The proxy did not recover with a %s request\n' "$fault" >&2
    exit 1
  fi
  dc exec -T router mv /policy/request.saved /policy/request.json
  api "$base/api/admin/routing" | jq -e --arg revision "$revision" \
    '.status.revision == $revision and .status.state == "applied"' >/dev/null
  printf 'The last applied proxy recovers with a %s request\n' "$fault"
done

# The previous proxy's recovery is insufficient if the gateway cannot
# restart or republishes an empty policy when the desired request is lost.
for fault in missing malformed; do
  dc exec -T router sh -ec '
    test -s /policy/applied.json
    mv /policy/request.json /policy/request.saved
    if test "$1" = malformed; then printf "{\n" >/policy/request.json; fi
  ' sh "$fault"
  restart_gateway
  dc exec -T wg-easy cat /policy/request.json | jq -e --arg revision "$revision" '
    .revision == $revision and (.groups | length == 2)
  ' >/dev/null
  dc exec -T client-a wg-quick down /tmp/client.conf
  connect_fixture_peer client-a "$a"
  for attempt in $(seq 1 12); do
    seen=$(dc exec -T client-a curl -fsS --max-time 2 "$fixture_url/" 2>/dev/null || true)
    if test "$seen" = "$by_ip"; then break; fi
    test -z "$seen"
    sleep 1
  done
  test "$seen" = "$by_ip"
  printf 'Restarting wg-easy restores the last applied exit with a %s request\n' "$fault"
done
dc exec -T client-b wg-quick down /tmp/client.conf
connect_fixture_peer client-b "$b"

# A rejected revision cannot unassign one peer while rejecting another group's rule.
cp "$scratch/policy.json" "$scratch/before-rejected-removal.json"
active_revision=$revision
jq '.groups[0].clients = [] |
  .groups[1].rules += [{kind:"regex", value:"(?<=a)b", exit:"BY", network:"any", port:null}]' \
  "$scratch/before-rejected-removal.json" >"$scratch/policy.json"
apply_policy error
dc exec -T router cat /policy/applied.json | jq -e --arg active "$active_revision" '
  .revision == $active
' >/dev/null
test "$(dc exec -T client-a curl -fsS --max-time 6 "$fixture_url/")" = "$by_ip"
dc exec -T router mv /policy/request.json /policy/request.saved
revision=$active_revision
wait_policy
test "$(dc exec -T client-a curl -fsS --max-time 6 "$fixture_url/")" = "$by_ip"
printf 'Removing the rejected request restores the running revision status\n'
mv "$scratch/before-rejected-removal.json" "$scratch/policy.json"
apply_policy
printf 'A rejected removal preserves the active BY assignment\n'

# A validated candidate also needs to keep the old guard if committing its
# snapshot fails after the candidate takes over the transparent listeners.
dc exec -T router sh -ec 'mv /policy/applied.json /policy/applied.saved; mkdir /policy/applied.json'
cp "$scratch/policy.json" "$scratch/before-commit-failure.json"
jq '.groups[0].clients = []' "$scratch/before-commit-failure.json" >"$scratch/policy.json"
apply_policy error
test "$(dc exec -T client-a curl -fsS --max-time 6 "$fixture_url/")" = "$by_ip"
dc exec -T router sh -ec 'rmdir /policy/applied.json; mv /policy/applied.saved /policy/applied.json'
mv "$scratch/before-commit-failure.json" "$scratch/policy.json"
apply_policy
printf 'Failed snapshot commit restores the old capture and exit\n'

# A temporarily missing staging directory must not strand a new revision.
dc exec -T router mv /run/wg-routing /run/wg-routing.saved
cp "$scratch/policy.json" "$scratch/before-staging-error.json"
jq '.groups[0] |= (.defaultExit = "NL" | .rules = [])' \
  "$scratch/before-staging-error.json" > "$scratch/policy.json"
apply_policy error
test "$(dc exec -T client-a curl -fsS --max-time 6 "$fixture_url/")" = "$by_ip"
dc exec -T router mv /run/wg-routing.saved /run/wg-routing
wait_policy
test "$(dc exec -T client-a curl -fsS --max-time 6 "$fixture_url/")" = "$nl_ip"
mv "$scratch/before-staging-error.json" "$scratch/policy.json"
apply_policy
printf 'A missing staging path reports failure and retries the same revision\n'

# A site-to-site peer carries both its own tunnel IP and a delegated LAN prefix.
api "$base/api/client/$a" >"$scratch/client-a-original.json"
jq '.serverAllowedIps += ["192.0.2.0/24"]' "$scratch/client-a-original.json" >"$scratch/client-a-lan.json"
api -d @"$scratch/client-a-lan.json" "$base/api/client/$a" >/dev/null
apply_policy
dc exec -T wg-easy sh -ec '
  wg show wg0 allowed-ips | grep -q 192.0.2.0/24
  ip route replace 192.0.2.0/24 dev wg0
  iptables -t nat -A POSTROUTING -s 192.0.2.0/24 -o eth0 -j MASQUERADE
'
dc exec -T client-a ip addr add 192.0.2.2/32 dev client
test "$(dc exec -T client-a curl -fsS --interface 192.0.2.2 --max-time 6 "$fixture_url/")" = "$by_ip"
api "$base/api/client/$b" | jq '.serverAllowedIps += ["192.0.2.128/25"]' >"$scratch/client-b-overlap.json"
test "$(http_status -d @"$scratch/client-b-overlap.json" "$base/api/client/$b")" = 409
test "$(dc exec -T client-a curl -fsS --interface 192.0.2.2 --max-time 6 "$fixture_url/")" = "$by_ip"
api -d @"$scratch/client-a-original.json" "$base/api/client/$a" >/dev/null
apply_policy
dc exec -T client-a ip addr del 192.0.2.2/32 dev client
dc exec -T wg-easy sh -ec '
  ip route del 192.0.2.0/24 dev wg0
  iptables -t nat -D POSTROUTING -s 192.0.2.0/24 -o eth0 -j MASQUERADE
'
printf 'Delegated LAN traffic uses BY and conflicting source ownership is rejected\n'

# Failure to acknowledge a valid policy must leave it serving traffic.
dc exec -T router sh -ec 'rm /policy/status.json; mkdir /policy/status.json'
jq '.groups[0].name = "Status retry"' "$scratch/policy.json" >"$scratch/status-retry.json"
mv "$scratch/status-retry.json" "$scratch/policy.json"
revision=$(api -X PUT -d @"$scratch/policy.json" "$base/api/admin/routing" | jq -er .revision)
for attempt in $(seq 1 8); do
  applied_revision=$(dc exec -T router cat /policy/applied.json | jq -er .revision)
  if test "$applied_revision" = "$revision" &&
    dc logs --tail=20 router | grep -q 'EISDIR.*status\.json'; then break; fi
  sleep 1
done
test "$applied_revision" = "$revision"
dc logs --tail=20 router | grep -q 'EISDIR.*status\.json'
test "$(dc exec -T client-a curl -fsS --max-time 6 "$fixture_url/")" = "$by_ip"
dc exec -T router rmdir /policy/status.json
for attempt in $(seq 1 8); do
  if api "$base/api/admin/routing" | jq -e --arg revision "$revision" \
    '.status.revision == $revision and .status.state == "applied"' >/dev/null; then break; fi
  sleep 1
done
api "$base/api/admin/routing" | jq -e --arg revision "$revision" \
  '.status.revision == $revision and .status.state == "applied"' >/dev/null
printf 'The proxy keeps serving a policy and retries its acknowledgement\n'

# A client can keep using a cached synthetic DNS address when the companion
# container is replaced. Resolving a different name must not repurpose it.
cached_home=$(lookup client-a home.by)
test -n "$cached_home"
dc up -d --no-deps --force-recreate router
cached_exception=''
for attempt in $(seq 1 12); do
  cached_exception=$(lookup client-a exception.by || true)
  if test -n "$cached_exception"; then break; fi
  sleep 1
done
test -n "$cached_exception"
test "$cached_exception" != "$cached_home"
test "$(lookup client-a home.by)" = "$cached_home"
test "$(dc exec -T client-a curl -fsS --max-time 5 "http://$cached_home/")" = "$by_ip"
printf 'Cached domain address preserves its exit after router recreation\n'

jq --arg pattern '(?i)^exception\.by$' '.groups[0].rules[0] |= (.kind = "regex" | .value = $pattern)' \
  "$scratch/policy.json" > "$scratch/regex.json"
mv "$scratch/regex.json" "$scratch/policy.json"
apply_policy
assert_exit client-a exception.by "$nl_ip"

jq '.groups[0].rules |= [.[1], .[0], .[2], .[3]]' "$scratch/policy.json" > "$scratch/reordered.json"
mv "$scratch/reordered.json" "$scratch/policy.json"
apply_policy
assert_exit client-a exception.by "$by_ip"

# A rejected request must not displace the last applied policy on restart.
cp "$scratch/policy.json" "$scratch/valid.json"
jq '.groups[0].rules[0] |= (.kind = "regex" | .value = "(?<=a)b")' \
  "$scratch/valid.json" > "$scratch/policy.json"
apply_policy error
dc restart router
for attempt in $(seq 1 10); do
  if test "$(dc exec -T client-a curl -fsS --max-time 2 "$fixture_url/" 2>/dev/null || true)" = "$by_ip"; then
    break
  fi
  sleep 1
done
test "$(dc exec -T client-a curl -fsS --max-time 4 "$fixture_url/")" = "$by_ip"
printf 'Rejected policy preserves forwarding across router restart\n'

# The router can start before the shared namespace has a WireGuard interface.
# Retry the last valid policy once the interface is ready, even if the newest
# request is still rejected.
dc exec -T wg-easy wg-quick down wg0
dc restart router
for attempt in $(seq 1 8); do
  if dc logs --tail=15 router | grep -q 'Device "wg0" does not exist'; then break; fi
  sleep 1
done
dc logs --tail=15 router | grep -q 'Device "wg0" does not exist'
dc exec -T wg-easy wg-quick up wg0
for attempt in $(seq 1 12); do
  seen=$(dc exec -T client-a curl -fsS --max-time 2 "$fixture_url/" 2>/dev/null || true)
  if test "$seen" = "$by_ip"; then break; fi
  test -z "$seen"
  sleep 1
done
test "$seen" = "$by_ip"
printf 'Last valid policy recovers after the WireGuard interface appears\n'

cp "$scratch/valid.json" "$scratch/policy.json"
apply_policy

# A duplicate peer assignment is rejected and leaves the active policy intact.
jq --argjson peer "$a" '.groups[1].clients += [$peer]' "$scratch/policy.json" > "$scratch/duplicate.json"
test "$(http_status -X PUT -d @"$scratch/duplicate.json" "$base/api/admin/routing")" = 400
assert_exit client-a exception.by "$by_ip"

# A deleted peer may have its address allocated again before the companion
# can accept a replacement request. Its ACL and routing guards must not follow it.
put_access "$a" '{"deny":["10.219.77.0/24"],"allow":[]}'
cp "$scratch/policy.json" "$scratch/before-reuse.json"
jq '.groups[1].rules += [{kind:"regex",value:"(?<=a)b",exit:"BY",network:"any",port:null}]' \
  "$scratch/before-reuse.json" > "$scratch/policy.json"
apply_policy error
restart_gateway
for alias in client-a client-b; do
  dc exec -T "$alias" wg-quick down /tmp/client.conf
done
connect_fixture_peer client-a "$a"
connect_fixture_peer client-b "$b"
wait_policy error
peer_ip() {
  dc exec -T "$1" ip -4 -o address show dev client | awk '{print $4}'
}
old_ip=$(peer_ip client-a)
pause_wireguard_sync() {
  dc exec -T wg-easy sh -ec '
  rm -f /tmp/wg-sync-paused /tmp/wg-sync-release /tmp/wg-sync-fail
  mv /usr/bin/wg /usr/bin/wg-real
  cat >/usr/bin/wg
  chmod 0755 /usr/bin/wg
' <<'WRAPPER'
#!/bin/sh
if [ "$1" = syncconf ]; then
  touch /tmp/wg-sync-paused
  if test -f /tmp/wg-sync-fail; then exit 1; fi
  for attempt in $(seq 1 30); do
    test -f /tmp/wg-sync-release && break
    sleep 1
  done
fi
exec /usr/bin/wg-real "$@"
WRAPPER
}
wait_wireguard_sync() {
  for attempt in $(seq 1 10); do
    if dc exec -T wg-easy test -f /tmp/wg-sync-paused; then return; fi
    sleep 1
  done
  return 1
}
resume_wireguard_sync() {
  dc exec -T wg-easy touch /tmp/wg-sync-release
  wait "$1"
  dc exec -T wg-easy mv /usr/bin/wg-real /usr/bin/wg
}
# The old peer remains connected during deletion and must not escape over NL.
pause_wireguard_sync
api -X DELETE "$base/api/client/$a" >/dev/null &
delete_job=$!
wait_wireguard_sync
seen=$(dc exec -T client-a curl -fsS --max-time 4 "$fixture_url/" || true)
resume_wireguard_sync "$delete_job"
test -z "$seen"
printf 'The departing peer cannot escape to NL during WireGuard sync\n'
replacement=$(api -d '{"name":"replacement","expiresAt":null}' "$base/api/client" | jq -er .clientId)
dc exec -T client-a wg-quick down /tmp/client.conf
connect_fixture_peer client-a "$replacement"
test "$(peer_ip client-a)" = "$old_ip"
test "$(dc exec -T client-a curl -fsS --max-time 6 "$fixture_url/")" = "$nl_ip"
printf 'Reallocated client IP does not inherit former routing or ACL protection after restart\n'

# Assign the new peer while the guest policy is still invalid. Its marker must
# also differ from the original peer's marker when both have the same source IP.
jq --argjson replacement "$replacement" '.groups[0].clients = [] | .groups[1].clients += [$replacement]' \
  "$scratch/policy.json" > "$scratch/new-owner.json"
mv "$scratch/new-owner.json" "$scratch/policy.json"
apply_policy error
if dc exec -T client-a curl -fsS --max-time 3 "$fixture_url/"; then
  printf '\nNewly assigned peer inherited routing from the previous address owner\n' >&2
  exit 1
fi
printf 'Rejected reassignment does not activate the deleted peer policy\n'


jq --argjson replacement "$replacement" '.groups[0].clients = [$replacement] | .groups[1].clients = []' \
  "$scratch/before-reuse.json" > "$scratch/unassigned.json"
mv "$scratch/unassigned.json" "$scratch/policy.json"
apply_policy

# A CIDR edit changes the peer configuration first. The separate interface
# restart then activates the new server subnet without another policy revision.
jq --argjson peer "$b" '.groups[1].clients = [$peer]' "$scratch/policy.json" > "$scratch/assigned.json"
mv "$scratch/assigned.json" "$scratch/policy.json"
apply_policy
dc exec -T client-b wg-quick down /tmp/client.conf
connect_fixture_peer client-b "$b"
test "$(dc exec -T client-b curl -fsS --max-time 8 "$fixture_url/")" = "$nl_ip"
old_guest_ip=$(peer_ip client-b)
pause_wireguard_sync
api -d '{"ipv4Cidr":"10.219.77.0/25","ipv6Cidr":"fd8d:219:77::/64"}' \
  "$base/api/admin/interface/cidr" >/dev/null &
cidr_job=$!
wait_wireguard_sync
request=$(dc exec -T wg-easy cat /policy/request.json)
revision=$(printf '%s\n' "$request" | jq -er .revision)
printf '%s\n' "$request" | jq -e --arg address "${old_guest_ip%/*}" --argjson owner "$replacement" \
  '.sourcePeers[$address] == $owner' >/dev/null
for attempt in $(seq 1 12); do
  state=$(api "$base/api/admin/routing" | jq -r --arg revision "$revision" \
    '.status | select(.revision == $revision) | .state')
  if test "$state" = applied; then break; fi
  sleep 1
done
test "$state" = applied
seen=$(dc exec -T client-b curl -fsS --max-time 4 "$fixture_url/" || true)
resume_wireguard_sync "$cidr_job"
if test -n "$seen"; then
  printf 'The old peer reached %s while its address was being reassigned\n' "$seen" >&2
  exit 1
fi
printf 'A changing source IP owner stays blocked until WireGuard syncs\n'
capture_rules() {
  dc exec -T wg-easy nft list chain inet wg_easy_routing capture
}
capture_rules | grep -q 'ip daddr 10.219.77.0/24'
api -X POST "$base/api/admin/interface/restart" >/dev/null
dc exec -T wg-easy ip -4 -o addr show dev wg0 | grep -q '10.219.77.1/25'
for attempt in $(seq 1 10); do
  if capture_rules | grep -q 'ip daddr 10.219.77.0/25'; then break; fi
  sleep 1
done
if ! capture_rules | grep -q 'ip daddr 10.219.77.0/25'; then
  capture_rules >&2
  exit 1
fi
for alias in client-a client-b; do
  dc exec -T "$alias" wg-quick down /tmp/client.conf
done
connect_fixture_peer client-a "$replacement"
connect_fixture_peer client-b "$b"
assert_exit client-a home.by "$by_ip"
printf 'Routing exclusions follow the active WireGuard subnet\n'
jq '.groups[1].clients = []' "$scratch/policy.json" > "$scratch/guest.json"
mv "$scratch/guest.json" "$scratch/policy.json"
apply_policy

# The per-client firewall cannot be enabled over intercepting routing rules,
# and it must also prevent new assignments once the empty policy applies.
api "$base/api/admin/interface" | jq '.firewallEnabled = true' >"$scratch/firewall.json"
test "$(http_status -d @"$scratch/firewall.json" "$base/api/admin/interface")" = 409
mv "$scratch/policy.json" "$scratch/before-firewall.json"
printf '{"groups":[]}\n' >"$scratch/policy.json"
apply_policy
api -d @"$scratch/firewall.json" "$base/api/admin/interface" >/dev/null
test "$(http_status -X PUT -d @"$scratch/before-firewall.json" "$base/api/admin/routing")" = 409
jq '.firewallEnabled = false' "$scratch/firewall.json" | api -d @- "$base/api/admin/interface" >/dev/null
mv "$scratch/before-firewall.json" "$scratch/policy.json"
apply_policy
printf 'Firewall and routing assignments reject activation together\n'

# A failed sync leaves the old keys and addresses live even though SQLite
# has already moved the addresses. Routing must wait for kernel recovery.
mv "$scratch/policy.json" "$scratch/before-sync-failure.json"
printf '{"groups":[]}\n' >"$scratch/policy.json"
apply_policy
test "$(dc exec -T client-b curl -fsS --max-time 6 "$fixture_url/")" = "$nl_ip"
old_guest_ip=$(peer_ip client-b)
pause_wireguard_sync
dc exec -T wg-easy touch /tmp/wg-sync-fail
test "$(http_status -d '{"ipv4Cidr":"10.219.77.0/24","ipv6Cidr":"fd8d:219:77::/64"}' \
  "$base/api/admin/interface/cidr")" = 500
dc exec -T wg-easy test -f /tmp/wg-sync-paused
dc exec -T wg-easy mv /usr/bin/wg-real /usr/bin/wg
api "$base/api/client/$replacement/configuration" >"$scratch/after-failed-sync.conf"
grep -Fq "Address = $old_guest_ip" "$scratch/after-failed-sync.conf"
code=$(http_status -X PUT -d @"$scratch/before-sync-failure.json" "$base/api/admin/routing")
if test "$code" != 409; then
  if test "$code" = 200; then
    for attempt in $(seq 1 6); do
      seen=$(dc exec -T client-b curl -fsS --max-time 3 "$fixture_url/" || true)
      if test "$seen" = "$by_ip"; then
        printf 'The old peer used the new owner routing after failed sync\n' >&2
        break
      fi
      sleep 1
    done
  fi
  printf 'Expected routing changes to wait after a failed sync, got HTTP %s\n' "$code" >&2
  exit 1
fi
test "$(http_status -d @"$scratch/firewall.json" "$base/api/admin/interface")" = 409
test "$(dc exec -T client-b curl -fsS --max-time 6 "$fixture_url/")" = "$nl_ip"
api -X POST "$base/api/admin/interface/restart" >/dev/null
for alias in client-a client-b; do
  dc exec -T "$alias" wg-quick down /tmp/client.conf
done
connect_fixture_peer client-a "$replacement"
connect_fixture_peer client-b "$b"
mv "$scratch/before-sync-failure.json" "$scratch/policy.json"
apply_policy
assert_exit client-a home.by "$by_ip"
assert_exit client-b home.by "$nl_ip"
printf 'Failed peer sync blocks routing changes until WireGuard restart\n'

dc stop router
if dc exec -T client-a curl -fsS --max-time 3 "$fixture_url/"; then
  printf '\nAssigned traffic escaped without the router\n' >&2
  exit 1
fi

test "$(dc exec -T client-b curl -fsS --max-time 5 "$fixture_url/")" = "$nl_ip"
test "$(lookup client-b home.by)" = "$fixture_ip"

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
    ip route replace "$1/32" dev client
  ' sh "$fixture_ip"
done
test "$(dc exec -T client-b curl -fsS --max-time 6 "$fixture_url/")" = "$nl_ip"
if dc exec -T client-a curl -fsS --max-time 3 "$fixture_url/"; then
  printf '\nAssigned traffic escaped from the new namespace without the router\n' >&2
  exit 1
fi
printf 'Recreated WireGuard interface preserves the assigned-peer guard\n'

sh routing/test-dual-stack.sh "$router_image"
sh routing/test-startup-teardown.sh "$app_image"
printf 'Routing smoke test passed\n'
