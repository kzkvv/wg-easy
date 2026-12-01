#!/bin/sh
set -eu

docker run --rm -i --network none --cap-add NET_ADMIN --device /dev/net/tun \
  --entrypoint /bin/sh "${1:?Pass the built wg-easy image}" -eu <<'CONTAINER'
export WG_ROUTING_DIR=/policy DISABLE_IPV6=true DISABLE_VERSION_CHECK=true
mkdir -p /policy
ip link add wg0 type wireguard
wg set wg0 listen-port 51820
ip link set wg0 up
nft add table inet wg_easy_eligibility
nft add chain inet wg_easy_eligibility previous_guard

# Simulate a failing PreDown hook while the previous kernel interface survives.
mv /usr/bin/wg-quick /usr/bin/wg-quick-real
cat >/usr/bin/wg-quick <<'WG_QUICK'
#!/bin/sh
if [ "$1" = down ]; then
  touch /tmp/teardown-failed
  exit 1
fi
exec /usr/bin/wg-quick-real "$@"
WG_QUICK
chmod 0755 /usr/bin/wg-quick
if timeout 15 node /app/server/index.mjs >/tmp/startup.log 2>&1; then
  printf 'wg-easy started despite the failed teardown\n' >&2
  exit 1
fi
grep -q 'Failed to connect to Database:' /tmp/startup.log
test -f /tmp/teardown-failed
test "$(wg show wg0 listen-port)" = 51820
if test -e /policy/request.json ||
  ! nft list chain inet wg_easy_eligibility previous_guard >/dev/null 2>&1; then
  printf 'Startup replaced routing state while the previous wg0 was still live\n' >&2
  exit 1
fi
grep -q 'survived teardown' /tmp/startup.log
printf 'Failed startup teardown preserves the previous routing guard\n'
CONTAINER
