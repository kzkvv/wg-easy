import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { join } from 'node:path';

import { createError } from 'h3';

import Database from '#server/utils/Database';
import { WG_ENV } from '#server/utils/config';
import {
  asCidr,
  routingPeerMark,
  routingRevision,
  routingPolicySchema,
  routingRequestMaxBytes,
  routingRequestSchema,
  type RoutingPolicy,
  type RoutingRequest,
} from '#shared/routing/policy';

const directory = process.env.WG_ROUTING_DIR;
const emptyPolicy: RoutingPolicy = { groups: [] };
let queue: Promise<unknown> = Promise.resolve();
let peerSyncPending = false;
const pendingPeerChanges = new Set<string>();
const pendingPeerMarks = new Set<string>();

function serialized<T>(operation: () => Promise<T>) {
  const next = queue.then(operation);
  queue = next.catch(() => {});
  return next;
}

function requireSyncedPeers() {
  if (peerSyncPending) {
    throw createError({
      statusCode: 409,
      statusMessage:
        'WireGuard configuration is out of sync. Restart the interface before changing routing.',
    });
  }
}

async function readJson(name: string): Promise<unknown> {
  if (!directory) return null;
  try {
    return JSON.parse(await readFile(join(directory, name), 'utf8'));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw error;
  }
}

async function writeJson(name: string, value: unknown) {
  if (!directory) return;
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const temporary = join(directory, '.' + randomUUID());
  try {
    await writeFile(temporary, JSON.stringify(value) + '\n', {
      flag: 'wx',
      mode: 0o600,
    });
    await rename(temporary, join(directory, name));
  } finally {
    await rm(temporary, { force: true });
  }
}

async function loadPolicy() {
  const request = routingRequestSchema
    .nullable()
    .parse(await readJson('request.json'));
  return (
    request?.policy ??
    routingPolicySchema.parse((await readJson('policy.json')) ?? emptyPolicy)
  );
}

async function runtimeRequest(policy: RoutingPolicy): Promise<RoutingRequest> {
  const wg = await Database.interfaces.get();
  const peers = await Database.clients.getAllPublic({});
  const byId = new Map(
    peers.filter((peer) => peer.enabled).map((peer) => [peer.id, peer])
  );
  const sourcePeers: Record<string, number> = {};
  const groups = wg.firewallEnabled
    ? []
    : policy.groups.flatMap(({ clients, ...group }) => {
        const sources = clients.flatMap((id) => {
          const peer = byId.get(id);
          if (!peer || peer.interfaceId !== wg.name) return [];
          const addresses = WG_ENV.DISABLE_IPV6
            ? [peer.ipv4Address]
            : [peer.ipv4Address, peer.ipv6Address];
          for (const address of addresses) sourcePeers[address] = id;
          return addresses;
        });
        return sources.length ? [{ ...group, sources }] : [];
      });

  return routingRequestSchema.parse({
    version: 1,
    revision: routingRevision(groups, sourcePeers),
    groups,
    sourcePeers,
    policy,
  });
}

async function installIngressGuard(
  request: RoutingRequest,
  includePendingPeers = true
) {
  const wg = await Database.interfaces.get();
  if (!/^[a-zA-Z0-9_.-]{1,15}$/.test(wg.name)) {
    throw new Error('Invalid routing interface name');
  }
  const sources = request.groups.flatMap((group) => group.sources);
  const peerMaps: string[] = [];
  const capture: string[] = [];
  const forward: string[] = [];
  for (const [protocol, cidr] of [
    ['ip', wg.ipv4Cidr],
    ['ip6', wg.ipv6Cidr],
  ] as const) {
    const family = protocol === 'ip' ? 4 : 6;
    const members = sources.filter((address) => isIP(address) === family);
    const blocked = includePendingPeers
      ? [...new Set([...members, ...pendingPeerChanges])].filter(
          (address) => isIP(address) === family
        )
      : members;
    if (!blocked.length) continue;
    const subnet = asCidr(cidr);
    if (!subnet) throw new Error('Invalid routing client subnet');
    const source = 'iifname "' + wg.name + '" ' + protocol + ' saddr ';
    forward.push(
      source +
        '{ ' +
        blocked.join(', ') +
        ' } ' +
        protocol +
        ' daddr != ' +
        subnet +
        ' drop'
    );
    const eligible = includePendingPeers
      ? members.filter((address) => !pendingPeerMarks.has(address))
      : members;
    if (!eligible.length) continue;
    const match = source + '{ ' + eligible.join(', ') + ' }';
    const map = 'peer_marks' + family;
    const addressType = family === 4 ? 'ipv4_addr' : 'ipv6_addr';
    const entries = eligible.map(
      (address) =>
        address + ' : ' + routingPeerMark(request.sourcePeers?.[address])
    );
    peerMaps.push(
      'map ' +
        map +
        ' { type ' +
        addressType +
        ' : mark; elements = { ' +
        entries.join(', ') +
        ' }; }'
    );
    capture.push(match + ' meta mark set ' + protocol + ' saddr map @' + map);
  }

  const rules = [
    'destroy table inet wg_easy_eligibility',
    'table inet wg_easy_eligibility {',
    ...peerMaps,
    'chain eligible { type filter hook prerouting priority mangle - 5; policy accept;',
    ...capture,
    '}',
    'chain forward_guard { type filter hook forward priority -2; policy accept;',
    ...forward,
    '}',
    '}',
    '',
  ].join('\n');
  const result = spawnSync('nft', ['-f', '-'], {
    input: rules,
    encoding: 'utf8',
    timeout: 10000,
  });
  if (result.status !== 0) {
    throw new Error(
      'Could not apply the routing ingress guard: ' +
        (result.stderr?.trim() || result.error?.message)
    );
  }
}

async function publishPolicy(policy: RoutingPolicy, waitForPeerSync = false) {
  const next = await runtimeRequest(policy);
  if (Buffer.byteLength(JSON.stringify(next) + '\n') > routingRequestMaxBytes) {
    throw createError({
      statusCode: 413,
      statusMessage: 'Routing policy is too large',
    });
  }
  const previous = routingRequestSchema
    .nullable()
    .parse(await readJson('request.json'));
  if (waitForPeerSync) {
    // Keep departed addresses blocked and withhold new marks until
    // WireGuard actually assigns those addresses to the new peers.
    for (const group of previous?.groups ?? []) {
      for (const address of group.sources) pendingPeerChanges.add(address);
    }
    for (const [address, peer] of Object.entries(next.sourcePeers ?? {})) {
      if (previous?.sourcePeers?.[address] !== peer) {
        pendingPeerMarks.add(address);
      }
    }
  }
  await installIngressGuard(next);
  try {
    await writeJson('request.json', next);
  } catch (error) {
    await installIngressGuard(previous ?? (await runtimeRequest(emptyPolicy)));
    throw error;
  }
  return next;
}

export function refreshRoutingPolicy<T>(
  sync?: () => Promise<void>,
  update?: () => Promise<T>
) {
  const refresh = async () => {
    const result = await update?.();
    if (!directory) {
      await sync?.();
      return result;
    }
    // The database update can commit even when the kernel update fails.
    // Keep rejecting new assignments until both views agree again.
    if (sync) peerSyncPending = true;
    // Keep stale identifiers from being reactivated if a peer is removed.
    const policy = await loadPolicy();
    const peers = new Set(
      (await Database.clients.getAllPublic({})).map((peer) => peer.id)
    );
    const cleaned = {
      groups: policy.groups.map((group) => ({
        ...group,
        clients: group.clients.filter((id) => peers.has(id)),
      })),
    };
    const next = await publishPolicy(cleaned, Boolean(sync));
    if (sync) {
      await sync();
      await installIngressGuard(next, false);
      pendingPeerChanges.clear();
      pendingPeerMarks.clear();
      peerSyncPending = false;
    }
    return result;
  };
  return directory ? serialized(refresh) : refresh();
}

export async function getRoutingPolicy() {
  const [policy, peers, wg, status] = await Promise.all([
    loadPolicy(),
    Database.clients.getAllPublic({}),
    Database.interfaces.get(),
    readJson('status.json'),
  ]);
  return {
    available: Boolean(directory),
    firewallEnabled: wg.firewallEnabled,
    policy,
    clients: peers.map(({ id, name, enabled }) => ({ id, name, enabled })),
    status: status as {
      revision: string;
      state: 'applied' | 'error';
      message?: string;
    } | null,
  };
}

export function saveRoutingPolicy(policy: RoutingPolicy) {
  if (!directory) {
    throw createError({
      statusCode: 409,
      statusMessage: 'Routing service is not configured',
    });
  }
  return serialized(async () => {
    requireSyncedPeers();
    const [wg, peers] = await Promise.all([
      Database.interfaces.get(),
      Database.clients.getAllPublic({}),
    ]);
    const assigned = policy.groups.flatMap((group) => group.clients);
    if (wg.firewallEnabled && assigned.length) {
      throw createError({
        statusCode: 409,
        statusMessage:
          'Per-client firewall and routing assignments cannot be active together',
      });
    }
    const ids = new Set(peers.map((peer) => peer.id));
    if (assigned.some((id) => !ids.has(id))) {
      throw createError({
        statusCode: 400,
        statusMessage: 'Routing policy references a missing client',
      });
    }
    const { revision } = await publishPolicy(policy);
    return { revision };
  });
}

export function updateWithRoutingFirewallGuard<T>(update: () => Promise<T>) {
  if (!directory) return update();
  return serialized(async () => {
    requireSyncedPeers();
    const policy = await loadPolicy();
    const request = (await readJson('request.json')) as RoutingRequest | null;
    const status = (await readJson('status.json')) as {
      revision?: string;
      state?: string;
    } | null;
    if (
      policy.groups.some((group) => group.clients.length) ||
      (request &&
        (request.groups.length ||
          status?.revision !== request.revision ||
          status.state !== 'applied'))
    ) {
      throw createError({
        statusCode: 409,
        statusMessage:
          'Clear routing assignments and wait for the routing service before enabling per-client firewall',
      });
    }
    return update();
  });
}
