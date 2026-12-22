#!/bin/sh
set -eu

docker run --rm -i --network none --cap-add NET_ADMIN \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  --entrypoint sh "${1:?Pass the built routing image}" -eu <<'CONTAINER'
mkdir -p /policy
export ROUTING_WG_INTERFACE='wg+lab=1'
ip link add "$ROUTING_WG_INTERFACE" type dummy
ip -4 addr add 192.0.2.1/24 dev "$ROUTING_WG_INTERFACE"
ip -6 addr add fd8d:219:77::1/64 dev "$ROUTING_WG_INTERFACE"
ip link set "$ROUTING_WG_INTERFACE" up
ip -4 route add default dev "$ROUTING_WG_INTERFACE"
node --input-type=module <<'POLICY'
import { writeFileSync } from 'node:fs';
import { routingRevision } from './policy.ts';

const source = 'fd8d:219:77::2';
const groups = [{ name: 'IPv6', defaultExit: 'NL', rules: [], sources: [source] }];
const sourcePeers = { [source]: 7 };
const access = [{
  peerId: 7,
  sources: [source],
  deny: { domains: ['denied.example'], ips: ['fc00::/7'] },
  allow: { domains: ['allowed.example'], ips: ['fd00::/8'] },
  outsideAllowedIps: ['0.0.0.0/0', '2001:db8::/32'],
}];
writeFileSync('/policy/request.json', JSON.stringify({
  version: 1,
  revision: routingRevision(groups, sourcePeers, access),
  groups,
  sourcePeers,
  access,
}));
POLICY
node run.ts &
worker=$!
trap 'kill "$worker"; wait "$worker"' EXIT
for attempt in $(seq 1 10); do
  if grep -q '"state":"applied"' /policy/status.json 2>/dev/null; then break; fi
  sleep 1
done
grep -q '"state":"applied"' /policy/status.json
ss -H -ltnpe 'sport = :17891' | grep -q 'v6only:0'
nft list chain inet wg_easy_routing destination_access |
  grep -F 'ip6 daddr != fc00::/18 ip6 daddr fc00::/7 drop'
nft list chain inet wg_easy_routing translated_access | grep -F 'ip6 daddr fc00::/7 drop'
nft list chain inet wg_easy_routing destination_access | grep -F 'ip6 daddr != fd00::/8 drop'

# A connection refusal also fails the test. The running socket must be
# protected by the guard, which drops the SYN for both address families.
node --input-type=module <<'PROBE'
import { connect } from 'node:net';

for (const host of ['127.0.0.1', '::1']) {
  await new Promise((resolve, reject) => {
    const socket = connect({ host, port: 17891 });
    socket.setTimeout(1000, () => {
      socket.destroy();
      resolve();
    });
    socket.once('connect', () => {
      socket.destroy();
      reject(new Error('Unguarded connection to the IPv6 listener via ' + host));
    });
    socket.once('error', reject);
  });
}
PROBE
printf 'Transparent IPv6 listener drops unmarked IPv4 and IPv6 connections\n'
CONTAINER
