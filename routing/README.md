# Routing groups

This optional deployment runs sing-box in the WireGuard container's network
namespace. Ordinary WireGuard clients use the same VPN tunnel. The routing
service selects an internet exit from their original source IP and the group's
ordered rules.

## Local Docker test

Run from the repository root with Docker Compose, curl, jq and OpenSSL:

    sh routing/smoke.sh

The stand uses two WireGuard peers, a second WireGuard tunnel as the BY exit and
a fixture that reports the source IP it saw. Its admin port binds to a random
loopback port. The script creates an isolated Compose project and removes its
containers, data volumes and test credentials on exit. It checks the dual-stack
listener guard in a separate container without external network access.

Docker Compose owns the test addresses. If the default bridge subnet overlaps
an existing network, run `ROUTING_TEST_PREFIX=172.29.228 sh routing/smoke.sh`.
The DNS fixture returns the configured test HTTP address, plus an out-of-range
address for the mixed-answer access-control test.

## WireGuard gateway integration

- Give the companion the wg-easy network namespace using the Compose
  network_mode setting with service:wg-easy. Add the NET_ADMIN capability.
  Set IPv4 src_valid_mark and reverse-path filtering to 0 in this isolated
  namespace so marked TPROXY packets can reach the listener.
- Set WG_ROUTING_DIR=/policy in wg-easy. Mount the same dedicated policy volume
  at /policy in both containers. The service consumes only typed routing
  policies. It builds its own sing-box and nftables configuration.
- Mount a dedicated volume for the companion at /var/lib/wg-routing. It keeps
  FakeIP mappings stable across container recreation while clients may still
  have the old DNS answers cached.
- Provision an independent WireGuard link called wg-by in that namespace.
  Configure the far peer to forward and NAT through its own uplink. Bring the
  link up with Table = off. The service installs policy routes in its own tables.
- Set ROUTING_DNS_SERVER to an IPv4 or IPv6 resolver reachable from the
  container. The defaults are 1.1.1.1, ingress wg0 and BY device wg-by.
- Use a VPN profile that sends the destinations to be classified through
  WireGuard. Group policies only process TCP and UDP traffic that enters through
  the configured WireGuard interface.

## Client destination access

In a client's editor, **Destination access** accepts individual IPv4 or IPv6
addresses, CIDRs, and exact DNS names. A matching deny wins. A nonempty allow
list requires a match after the deny check. Leaving both lists empty preserves
the existing path. Lists are independent of routing-group membership and use
the same policy volume. The legacy Per-Client Firewall remains a separate mode.

Domain entries identify names resolved through this gateway's DNS. For an IP
connection without a managed hostname, put the IP or CIDR in the policy to
apply the same restriction. A DNS name can resolve to a shared public IP,
so a domain deny is distinct from denying that IP. Explicit proxy IP checks use
the resolved connection candidates. If any candidate matches a deny, or falls
outside an IP-only allowance, the connection is rejected before the exit is
selected. A pending policy change blocks affected peers until the companion
applies it. Check the applied status in the editor.

## Policy behavior

Open **Admin → Routing**. Assign each peer to one group. Rules are evaluated in
the displayed order and the group default covers the remaining destinations.
New groups start with NL. The companion only configures the BY link when a
group default or rule selects BY.
An assigned group reaches the ordinary VPS uplink through NL and the transit
WireGuard interface through BY. Unassigned peers keep the ordinary VPS exit.
Use a reachable DNS server in client profiles. The companion intercepts DNS
for group members and peers with domain access lists, including unassigned
peers. Other unassigned peers use their configured DNS server directly.
Connections without usable DNS or hostname information can still match IP rules.
Regular expressions use the sing-box Go regex syntax.

For a site-to-site peer, group rules also cover source prefixes in its Server
Allowed IPs. The peer must have working return routes for those prefixes.
An overlapping source owned by a different peer is rejected during routing or
peer configuration changes.

The group editor and client lists save against the document version they opened.
If another editor saves first, the server returns a conflict and leaves the
local draft intact. Copy your changes before reloading the current policy.
Edits made while a save is in flight remain unsaved. Use **Refresh status**
after a timeout or temporary error to check the submitted version without
saving again.

API clients can send the `policyVersion` returned by `GET /api/admin/routing`
in the `X-Routing-Policy-Version` header on either PUT. A stale version returns
HTTP 409. Each successful PUT returns the new `policyVersion` and the runtime
`revision`. Older scripts that omit the header still write unconditionally.
Changes that leave the runtime rules intact, such as renaming an empty group,
still update the recovery snapshot without restarting the routing process.

The companion confirms a revision after checking its configuration and opening
its listeners. It saves the last applied policy and retries recovery if the
WireGuard interface is still starting. If a replacement is rejected, previously
assigned peers can keep their last applied rules. The companion can restart
the proxy with those rules while the latest request is missing or unreadable.
If wg-easy restarts with a missing or unreadable desired request, it rebuilds
the last applied policy using the current WireGuard peers. During a policy
switch, previously assigned sources remain protected until the companion has
committed the replacement. If publishing the status fails, the companion
retries it while forwarding traffic.
Peer updates are checked against the routing request size limit before commit.
If existing data exceeds that limit at startup, the gateway blocks tunnel
traffic and leaves the admin panel available to reduce the policy.
Routing exclusions follow the active WireGuard subnet after an interface restart.

The WireGuard process installs its ingress guard before enabling the interface.
A departing peer's forwarding guard stays in place until WireGuard has removed
it. An address that changes owners can use the new owner's rules once WireGuard
applies the peer change. Assigned Internet traffic stays blocked while the
companion is unavailable.
If a WireGuard configuration change fails to sync, restart the interface
before changing routing assignments or enabling the per-client firewall.
If an old interface survives teardown during startup, wg-easy keeps the
previous routing guard and reports the teardown error.

The built-in per-client firewall filters forwarded traffic. The companion
intercepts traffic earlier. Clear both routing assignments and destination
lists and wait for the empty policy to apply before enabling that firewall.
