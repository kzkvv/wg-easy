import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { containsCidr, normalizeCidr } from 'cidr-tools';
import { createError } from 'h3';

import Database from '#server/utils/Database';
import { WG_ENV } from '#server/utils/config';
import {
  asCidr,
  sourceFamily,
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

async function readRequest(name: string) {
  try {
    const request = routingRequestSchema.nullable().parse(await readJson(name));
    if (
      request &&
      routingRevision(request.groups, request.sourcePeers) !== request.revision
    ) {
      throw new Error('Routing revision does not match the policy');
    }
    return { request, invalid: false };
  } catch (error) {
    console.error('Could not read routing ' + name, error);
    return { request: null, invalid: true };
  }
}

async function loadPolicy() {
  const desired = await readRequest('request.json');
  const applied = await readRequest('applied.json');
  const legacy =
    (desired.request?.policy ?? applied.request?.policy)
      ? null
      : await readJson('policy.json').catch(() => undefined);
  const oldPolicy = routingPolicySchema.safeParse(legacy);
  return {
    policy:
      desired.request?.policy ??
      applied.request?.policy ??
      (oldPolicy.success ? oldPolicy.data : emptyPolicy),
    desired: desired.request,
    applied: applied.request,
    // Preserve a repair path even if none of the known files can identify
    // the assigned peers. A new, empty installation has no such errors.
    blockAll:
      !desired.request?.policy &&
      !applied.request?.policy &&
      !oldPolicy.success &&
      (desired.invalid ||
        applied.invalid ||
        legacy !== null ||
        Boolean(desired.request || applied.request)),
  };
}

type PeerSource = { source: string; peerId: number };

type PeerSourceConfig = {
  id: number;
  enabled: boolean;
  ipv4Address: string;
  ipv6Address: string;
  serverAllowedIps: string[] | null;
};

async function liveSources(change?: PeerSourceConfig) {
  const wg = await Database.interfaces.get();
  const peers = await Database.clients.getAllPublic({});
  return peers.flatMap<PeerSource>((stored) => {
    const peer = stored.id === change?.id ? change : stored;
    if (!peer.enabled || stored.interfaceId !== wg.name) return [];
    const primary = WG_ENV.DISABLE_IPV6
      ? [peer.ipv4Address]
      : [peer.ipv4Address, peer.ipv6Address];
    const delegated = (peer.serverAllowedIps ?? []).flatMap((value) => {
      const cidr = asCidr(value);
      if (!cidr || (WG_ENV.DISABLE_IPV6 && sourceFamily(cidr) !== 4)) return [];
      return [normalizeCidr(cidr)];
    });
    return [...new Set([...primary, ...delegated])].map((source) => ({
      source,
      peerId: peer.id,
    }));
  });
}

function hasOverlappingOwner(
  owners: PeerSource[],
  source: string,
  peerId: number
) {
  const cidr = asCidr(source)!;
  return owners.some(
    ({ source: other, peerId: owner }) =>
      owner !== peerId &&
      sourceFamily(other) === sourceFamily(source) &&
      (containsCidr(cidr, asCidr(other)!) || containsCidr(asCidr(other)!, cidr))
  );
}

async function runtimeRequest(
  policy: RoutingPolicy,
  owners: PeerSource[],
  rejectOverlap = false
): Promise<RoutingRequest> {
  const wg = await Database.interfaces.get();
  const byId = new Map<number, string[]>();
  for (const { source, peerId } of owners) {
    const sources = byId.get(peerId) ?? [];
    sources.push(source);
    byId.set(peerId, sources);
  }
  const sourcePeers: Record<string, number> = {};
  const groups = wg.firewallEnabled
    ? []
    : policy.groups.flatMap(({ clients, ...group }) => {
        const sources = clients.flatMap((id) => {
          const candidates = byId.get(id) ?? [];
          return candidates.filter((source) => {
            if (rejectOverlap && hasOverlappingOwner(owners, source, id)) {
              throw createError({
                statusCode: 409,
                statusMessage:
                  'A routing client has a source network shared with another WireGuard peer',
              });
            }
            const cidr = asCidr(source)!;
            const covered = candidates.some(
              (other) =>
                other !== source &&
                other.includes('/') &&
                (asCidr(other) === cidr || containsCidr(asCidr(other)!, cidr))
            );
            if (!covered) sourcePeers[source] = id;
            return !covered;
          });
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

export async function assertRoutingPeerSources(change: PeerSourceConfig) {
  if (!directory) return;
  const { policy, applied } = await loadPolicy();
  const owners = await liveSources(change);
  await runtimeRequest(policy, owners, true);
  if (applied?.policy) await runtimeRequest(applied.policy, owners, true);
}

async function installIngressGuard(
  request: RoutingRequest,
  owners: PeerSource[],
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
  for (const [protocol, cidr, family] of [
    ['ip', wg.ipv4Cidr, 4],
    ['ip6', wg.ipv6Cidr, 6],
  ] as const) {
    const subnet = asCidr(cidr);
    if (!subnet) throw new Error('Invalid routing client subnet');
    const inbound = 'iifname "' + wg.name + '"';
    const source = inbound + ' ' + protocol + ' saddr ';
    const outside = ' ' + protocol + ' daddr != ' + subnet + ' drop';
    const blocked = new Set(
      sources.filter((ip) => sourceFamily(ip) === family)
    );
    if (includePendingPeers) {
      for (const ip of pendingPeerChanges) {
        if (sourceFamily(ip) === family) blocked.add(ip);
      }
      for (const ip of pendingPeerMarks) {
        if (sourceFamily(ip) === family) capture.push(source + ip + ' return');
      }
    }
    const hosts = [...blocked].filter((ip) => !ip.includes('/'));
    if (hosts.length)
      forward.push(source + '{ ' + hosts.join(', ') + ' }' + outside);
    for (const prefix of blocked) {
      if (prefix.includes('/')) forward.push(source + prefix + outside);
    }

    // Mark live ownership separately from the admin's desired assignments.
    // The existing router rules can still match their original peer on rejection.
    const members = owners.filter(
      ({ source }) => sourceFamily(source) === family
    );
    const exact = new Map(
      members
        .filter(({ source }) => !source.includes('/'))
        .map(({ source, peerId }) => [source, peerId])
    );
    if (exact.size) {
      const map = 'peer_marks' + family;
      const addressType = family === 4 ? 'ipv4_addr' : 'ipv6_addr';
      const entries = Array.from(
        exact,
        ([ip, id]) => ip + ' : ' + routingPeerMark(id)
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
      capture.push(
        source +
          '{ ' +
          [...exact.keys()].join(', ') +
          ' } meta mark set ' +
          protocol +
          ' saddr map @' +
          map +
          ' return'
      );
    }
    // WireGuard chooses the most specific delegated prefix.
    const delegated = members.filter(({ source }) => source.includes('/'));
    delegated.sort(
      (a, b) => Number(b.source.split('/')[1]) - Number(a.source.split('/')[1])
    );
    for (const { source: prefix, peerId } of delegated) {
      capture.push(
        source +
          prefix +
          ' meta mark set ' +
          routingPeerMark(peerId) +
          ' return'
      );
    }
  }

  applyNft([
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
  ]);
}

function applyNft(rules: string[]) {
  const result = spawnSync('nft', ['-f', '-'], {
    input: rules.join('\n') + '\n',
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

async function installBootstrapGuard(
  applied: RoutingRequest | null,
  owners: PeerSource[],
  blockAll: boolean
) {
  const wg = await Database.interfaces.get();
  const sources = applied?.groups.flatMap((group) => group.sources) ?? [];
  const rules = sources.flatMap((source) => {
    const family = sourceFamily(source);
    const protocol = family === 4 ? 'ip' : 'ip6';
    const subnet = asCidr(family === 4 ? wg.ipv4Cidr : wg.ipv6Cidr);
    const id = applied?.sourcePeers?.[source];
    if (
      id !== undefined &&
      !owners.some((owner) => owner.peerId === id && owner.source === source)
    )
      return [];
    return [
      'iifname "' +
        wg.name +
        '" ' +
        protocol +
        ' saddr ' +
        source +
        ' ' +
        protocol +
        ' daddr != ' +
        subnet +
        ' drop',
    ];
  });
  if (blockAll) {
    for (const [family, cidr] of [
      ['ip', wg.ipv4Cidr],
      ['ip6', wg.ipv6Cidr],
    ]) {
      rules.push(
        'iifname "' +
          wg.name +
          '" ' +
          family +
          ' daddr != ' +
          asCidr(cidr!) +
          ' drop'
      );
    }
  }
  applyNft([
    'destroy table inet wg_easy_bootstrap',
    'table inet wg_easy_bootstrap {',
    'chain forward_guard { type filter hook forward priority -2; policy accept;',
    ...rules,
    '}',
    '}',
  ]);
}

function checkRequestSize(next: RoutingRequest) {
  if (Buffer.byteLength(JSON.stringify(next) + '\n') > routingRequestMaxBytes) {
    throw createError({
      statusCode: 413,
      statusMessage: 'Routing policy is too large',
    });
  }
}

export function refreshRoutingPolicy<T>(
  sync?: () => Promise<void>,
  update?: () => Promise<T>
) {
  const refresh = async () => {
    if (!directory) {
      const result = await update?.();
      await sync?.();
      return result;
    }

    const previousOwners = sync ? await liveSources() : [];
    const state = await loadPolicy();
    const result = await update?.();
    if (sync) peerSyncPending = true;
    const peers = new Set(
      (await Database.clients.getAllPublic({})).map((peer) => peer.id)
    );
    const cleaned = {
      groups: state.policy.groups.map((group) => ({
        ...group,
        clients: group.clients.filter((id) => peers.has(id)),
      })),
    };
    const owners = await liveSources();
    const next = await runtimeRequest(cleaned, owners);
    checkRequestSize(next);
    if (sync) {
      const old = new Map(
        previousOwners.map(({ source, peerId }) => [source, peerId])
      );
      const current = new Map(
        owners.map(({ source, peerId }) => [source, peerId])
      );
      for (const request of [state.desired, state.applied, next]) {
        for (const group of request?.groups ?? []) {
          for (const source of group.sources) {
            if (old.get(source) !== current.get(source))
              pendingPeerChanges.add(source);
          }
        }
      }
      for (const source of new Set([...old.keys(), ...current.keys()])) {
        if (old.get(source) !== current.get(source))
          pendingPeerMarks.add(source);
      }
    }
    if (state.blockAll || (!sync && state.applied)) {
      await installBootstrapGuard(state.applied, owners, state.blockAll);
    }
    await installIngressGuard(next, owners);
    if (!state.blockAll) await writeJson('request.json', next);
    if (sync) {
      await sync();
      await installIngressGuard(next, owners, false);
      pendingPeerChanges.clear();
      pendingPeerMarks.clear();
      peerSyncPending = false;
    }
    return result;
  };
  return directory ? serialized(refresh) : refresh();
}

export async function getRoutingPolicy() {
  const [{ policy, blockAll }, peers, wg, status] = await Promise.all([
    loadPolicy(),
    Database.clients.getAllPublic({}),
    Database.interfaces.get(),
    readJson('status.json').catch(() => null),
  ]);
  return {
    available: Boolean(directory),
    firewallEnabled: wg.firewallEnabled,
    policy,
    clients: peers.map(({ id, name, enabled }) => ({ id, name, enabled })),
    status: (blockAll
      ? {
          revision: '',
          state: 'error',
          message: 'No valid routing policy could be recovered',
        }
      : status) as {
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
    const owners = await liveSources();
    const next = await runtimeRequest(policy, owners, true);
    checkRequestSize(next);
    const state = await loadPolicy();
    // Install fail-closed protection for new assignments before publication.
    // The previous capture remains usable with the same live peer marks.
    const previous = await runtimeRequest(state.policy, owners);
    await installIngressGuard(next, owners, false);
    try {
      await writeJson('request.json', next);
    } catch (error) {
      await installIngressGuard(previous, owners, false);
      throw error;
    }
    return { revision: next.revision };
  });
}

export function updateWithRoutingFirewallGuard<T>(update: () => Promise<T>) {
  if (!directory) return update();
  return serialized(async () => {
    requireSyncedPeers();
    const { policy, desired: request, blockAll } = await loadPolicy();
    const status = (await readJson('status.json')) as {
      revision?: string;
      state?: string;
    } | null;
    if (
      blockAll ||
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
