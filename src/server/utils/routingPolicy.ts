import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import {
  containsCidr,
  excludeCidr,
  mergeCidr,
  normalizeCidr,
} from 'cidr-tools';
import { createError } from 'h3';

import Database from '#server/utils/Database';
import { isInterfaceName } from '#server/utils/interfaceName';
import { WG_ENV } from '#server/utils/config';
import type { RoutingStatus, RoutingWrite } from '#shared/routing/editor';
import {
  accessDestination,
  accessPendingChain,
  accessPendingTable,
  asCidr,
  bootstrapAccessChain,
  bootstrapTable,
  pendingPolicySnapshot,
  requestSources,
  type DestinationAccess,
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
      routingRevision(request.groups, request.sourcePeers, request.access) !==
        request.revision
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

type AllocationPeer = PeerSourceConfig & { interfaceId: string };

function peerSources(peers: AllocationPeer[], interfaceName: string) {
  return peers.flatMap<PeerSource>((peer) => {
    if (!peer.enabled || peer.interfaceId !== interfaceName) return [];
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

async function liveSources(change?: PeerSourceConfig) {
  const wg = await Database.interfaces.get();
  const peers = await Database.clients.getAllPublic({});
  return peerSources(
    peers.map((peer) =>
      peer.id === change?.id ? { ...peer, ...change } : peer
    ),
    wg.name
  );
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

function protectedPeerIds(policy: RoutingPolicy) {
  return [
    ...policy.groups.flatMap(({ clients }) => clients),
    ...(policy.access ?? []).map(({ clientId }) => clientId),
  ];
}

function assertDistinctSources(
  owners: PeerSource[],
  protectedPeers: Set<number>
) {
  if (
    owners.some(
      ({ source, peerId }) =>
        protectedPeers.has(peerId) &&
        hasOverlappingOwner(owners, source, peerId)
    )
  ) {
    throw createError({
      statusCode: 409,
      statusMessage:
        'A routing client has a source network shared with another WireGuard peer',
    });
  }
}

/** Validate the final rows inside the allocator's transaction, before commit. */
export async function routingAllocationValidator() {
  if (!directory) return;
  const { policy, applied } = await loadPolicy();
  const protectedPeers = new Set([
    ...protectedPeerIds(policy),
    ...(applied?.policy ? protectedPeerIds(applied.policy) : []),
  ]);
  if (!protectedPeers.size) return;
  const { name } = await Database.interfaces.get();
  return (peers: AllocationPeer[]) =>
    assertDistinctSources(peerSources(peers, name), protectedPeers);
}

async function runtimeRequest(
  policy: RoutingPolicy,
  owners: PeerSource[],
  rejectOverlap = false
): Promise<RoutingRequest> {
  const wg = await Database.interfaces.get();
  if (rejectOverlap)
    assertDistinctSources(owners, new Set(protectedPeerIds(policy)));
  const byId = new Map<number, string[]>();
  for (const { source, peerId } of owners) {
    const sources = byId.get(peerId) ?? [];
    sources.push(source);
    byId.set(peerId, sources);
  }
  const sourcePeers: Record<string, number> = {};
  const sourcesForPeer = (id: number) => {
    const candidates = byId.get(id) ?? [];
    return candidates.filter((source) => {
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
  };
  const groups = wg.firewallEnabled
    ? []
    : policy.groups.flatMap(({ clients, ...group }) => {
        const sources = clients.flatMap(sourcesForPeer);
        return sources.length ? [{ ...group, sources }] : [];
      });
  const access = (policy.access ?? []).flatMap(({ clientId, allow, deny }) => {
    if (!allow.length && !deny.length) return [];
    const sources = sourcesForPeer(clientId);
    if (!sources.length) return [];
    const allowed = compileAccessMatches(allow);
    return [
      {
        peerId: clientId,
        sources,
        deny: compileAccessMatches(deny),
        allow: allowed,
        // sing-box matches an IP predicate if any resolved address matches. A
        // complement match vetoes a mixed DNS answer with an unapproved address.
        outsideAllowedIps: allowed.ips.length
          ? excludeCidr(['0.0.0.0/0', '::/0'], allowed.ips)
          : [],
      },
    ];
  });

  return routingRequestSchema.parse({
    version: 1,
    revision: routingRevision(groups, sourcePeers, access),
    groups,
    sourcePeers,
    ...(access.length ? { access } : {}),
    policy,
  });
}

function compileAccessMatches(entries: string[]) {
  const ips: string[] = [];
  const domains = new Set<string>();
  for (const value of entries) {
    const match = accessDestination(value);
    if (match?.cidr) ips.push(normalizeCidr(match.cidr));
    if (match?.domain) domains.add(match.domain);
  }
  return { ips: mergeCidr(ips), domains: [...domains].sort() };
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
  if (!isInterfaceName(wg.name)) {
    throw new Error('Invalid routing interface name');
  }
  const sources = request.groups.flatMap(({ sources }) => sources);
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

function pendingAccessSources(): string[] {
  const result = spawnSync(
    'nft',
    ['-j', 'list', 'table', 'inet', accessPendingTable],
    {
      encoding: 'utf8',
      timeout: 10000,
    }
  );
  if (result.status !== 0) {
    if (result.stderr?.includes('No such file or directory')) return [];
    throw new Error(
      result.stderr?.trim() || 'Could not read the pending access barrier'
    );
  }
  type Element = string | { prefix: { addr: string; len: number } };
  const { nftables } = JSON.parse(result.stdout) as {
    nftables: Array<{ chain?: { name: string }; set?: { elem?: Element[] } }>;
  };
  if (!nftables.some(({ chain }) => chain?.name.startsWith('pending_')))
    return [];
  return nftables.flatMap(({ set }) =>
    (set?.elem ?? []).map((element) =>
      typeof element === 'string'
        ? element
        : element.prefix.addr + '/' + element.prefix.len
    )
  );
}

async function installAccessBarrier(
  next: RoutingRequest,
  prior: Array<RoutingRequest | null>,
  owners: PeerSource[],
  reconcileOwners = false
) {
  const wg = await Database.interfaces.get();
  const effective = new Map(
    (next.access ?? []).map((rule) => [rule.peerId, rule])
  );
  const changed = new Set<number>();
  for (const snapshot of prior) {
    const previous = new Map(
      (snapshot?.access ?? []).map((rule) => [rule.peerId, rule])
    );
    for (const id of new Set([...effective.keys(), ...previous.keys()])) {
      if (
        JSON.stringify(effective.get(id)) !== JSON.stringify(previous.get(id))
      ) {
        changed.add(id);
      }
    }
  }
  // Publication can overtake release of a previously committed snapshot.
  // Carry staged addresses forward, but after a kernel sync retain them only
  // where a live owner still has an accepted or proposed access policy.
  const carried = pendingAccessSources();
  const liveAccess = new Set(
    [next, ...prior].flatMap((snapshot) =>
      (snapshot?.access ?? []).map(({ peerId }) => peerId)
    )
  );
  const liveAccessSources = owners
    .filter(({ peerId }) => liveAccess.has(peerId))
    .map(({ source }) => asCidr(source)!);
  const pending = mergeCidr([
    ...(reconcileOwners
      ? excludeCidr(carried, excludeCidr(carried, liveAccessSources))
      : carried),
    ...owners
      .filter(({ peerId }) => changed.has(peerId))
      .map(({ source }) => asCidr(source)!),
  ]);
  if (!pending.length) {
    if (carried.length) applyNft(['destroy table inet ' + accessPendingTable]);
    return;
  }
  const sets: string[] = [];
  const rules: string[] = [];
  for (const [family, protocol, type] of [
    [4, 'ip', 'ipv4_addr'],
    [6, 'ip6', 'ipv6_addr'],
  ] as const) {
    const addresses = pending.filter(
      (source) => sourceFamily(source) === family
    );
    if (!addresses.length) continue;
    sets.push(
      'set blocked' +
        family +
        ' { type ' +
        type +
        '; flags interval; elements = { ' +
        addresses.join(', ') +
        ' }; }'
    );
    rules.push(
      'iifname "' +
        wg.name +
        '" ' +
        protocol +
        ' saddr @blocked' +
        family +
        ' drop'
    );
  }
  applyNft([
    'destroy table inet ' + accessPendingTable,
    'table inet ' + accessPendingTable + ' {',
    ...sets,
    'chain ' +
      accessPendingChain(next.revision) +
      ' { type filter hook prerouting priority mangle - 6; policy accept;',
    ...rules,
    '}',
    '}',
  ]);
}

async function installBootstrapGuard(
  applied: RoutingRequest | null,
  owners: PeerSource[],
  blockAll: boolean
) {
  const wg = await Database.interfaces.get();
  const sources = applied?.groups.flatMap(({ sources }) => sources) ?? [];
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
        (id === undefined ? '' : ' meta mark ' + routingPeerMark(id)) +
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
  const accessSources =
    applied?.access?.flatMap(({ peerId, sources }) =>
      sources.flatMap((source) =>
        owners.some(
          (owner) => owner.peerId === peerId && owner.source === source
        )
          ? [{ source, peerId }]
          : []
      )
    ) ?? [];
  applyNft([
    'destroy table inet ' + bootstrapTable,
    'table inet ' + bootstrapTable + ' {',
    ...(applied && accessSources.length
      ? [
          'chain ' +
            bootstrapAccessChain(applied.revision) +
            ' { type filter hook prerouting priority mangle - 4; policy accept;',
          ...accessSources.map(
            ({ source, peerId }) =>
              'iifname "' +
              wg.name +
              '" ' +
              (sourceFamily(source) === 4 ? 'ip' : 'ip6') +
              ' saddr ' +
              source +
              ' meta mark ' +
              routingPeerMark(peerId) +
              ' drop'
          ),
          '}',
        ]
      : []),
    ...(blockAll
      ? [
          'chain input_guard { type filter hook input priority -2; policy accept;',
          'iifname "' + wg.name + '" drop',
          '}',
        ]
      : []),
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
      ...state.policy,
      ...(state.policy.access
        ? {
            access: state.policy.access.filter(({ clientId }) =>
              peers.has(clientId)
            ),
          }
        : {}),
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
        if (!request) continue;
        for (const source of requestSources(request)) {
          if (old.get(source) !== current.get(source))
            pendingPeerChanges.add(source);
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
    const pendingOwners = sync ? [...previousOwners, ...owners] : owners;
    await installAccessBarrier(
      next,
      [state.applied, state.desired],
      pendingOwners,
      !sync
    );
    await installIngressGuard(next, owners);
    const accessInUse = Boolean(
      next.access?.length ||
      state.applied?.access?.length ||
      state.desired?.access?.length
    );
    if (!state.blockAll && !accessInUse) await writeJson('request.json', next);
    // Do not release a changed access policy while previous WireGuard owners
    // are still in the kernel.
    if (sync) {
      await sync();
      await installIngressGuard(next, owners, false);
      await installAccessBarrier(
        next,
        [state.applied, state.desired],
        owners,
        true
      );
      pendingPeerChanges.clear();
      pendingPeerMarks.clear();
      peerSyncPending = false;
    }
    if (!state.blockAll && accessInUse) await writeJson('request.json', next);
    return result;
  };
  return directory ? serialized(refresh) : refresh();
}

function routingPolicyVersion(policy: RoutingPolicy) {
  return createHash('sha256').update(JSON.stringify(policy)).digest('hex');
}

export async function getRoutingPolicy() {
  const [{ policy, blockAll, desired, applied }, peers, wg, rawStatus] =
    await Promise.all([
      loadPolicy(),
      Database.clients.getAllPublic({}),
      Database.interfaces.get(),
      readJson('status.json').catch(() => null),
    ]);
  let status = rawStatus as RoutingStatus | null;
  if (blockAll) {
    status = {
      revision: '',
      state: 'error',
      message: 'No valid routing policy could be recovered',
    };
  } else if (
    status?.state === 'applied' &&
    desired &&
    (applied?.revision !== desired.revision ||
      pendingPolicySnapshot(desired, applied))
  ) {
    // The existing acknowledgement belongs to the previous document.
    status = null;
  }
  return {
    available: Boolean(directory),
    firewallEnabled: wg.firewallEnabled,
    policy,
    policyVersion: routingPolicyVersion(policy),
    clients: peers.map(({ id, name, enabled }) => ({ id, name, enabled })),
    status,
  };
}

function updateRoutingPolicy(
  update: (previous: RoutingPolicy, knownClients: Set<number>) => RoutingPolicy,
  expectedPolicyVersion?: string
): Promise<RoutingWrite> {
  if (!directory) {
    throw createError({
      statusCode: 409,
      statusMessage: 'Routing service is not configured',
    });
  }
  return serialized(async () => {
    requireSyncedPeers();
    const state = await loadPolicy();
    if (
      expectedPolicyVersion !== undefined &&
      expectedPolicyVersion !== routingPolicyVersion(state.policy)
    ) {
      throw createError({
        statusCode: 409,
        statusMessage: 'Routing policy changed. Reload it before saving.',
      });
    }
    const [wg, peers] = await Promise.all([
      Database.interfaces.get(),
      Database.clients.getAllPublic({}),
    ]);
    const ids = new Set(peers.map((peer) => peer.id));
    const policy = routingPolicySchema.parse(update(state.policy, ids));
    const assigned = [
      ...policy.groups.flatMap((group) => group.clients),
      ...(policy.access ?? []).map(({ clientId }) => clientId),
    ];
    if (wg.firewallEnabled && assigned.length) {
      throw createError({
        statusCode: 409,
        statusMessage:
          'Per-client firewall cannot be combined with routing assignments or destination lists',
      });
    }
    if (assigned.some((id) => !ids.has(id))) {
      throw createError({
        statusCode: 400,
        statusMessage: 'Routing policy references a missing client',
      });
    }
    const owners = await liveSources();
    const next = await runtimeRequest(policy, owners, true);
    checkRequestSize(next);
    const previous = await runtimeRequest(state.policy, owners);
    await installAccessBarrier(next, [state.desired, state.applied], owners);
    try {
      await installIngressGuard(next, owners, false);
      await writeJson('request.json', next);
    } catch (error) {
      await installIngressGuard(previous, owners, false);
      if (state.desired?.revision === state.applied?.revision) {
        applyNft(['destroy table inet ' + accessPendingTable]);
      } else {
        await installAccessBarrier(previous, [state.applied], owners);
      }
      throw error;
    }
    return {
      revision: next.revision,
      policyVersion: routingPolicyVersion(policy),
    };
  });
}

export function saveRoutingPolicy(
  policy: RoutingPolicy,
  expectedPolicyVersion?: string
) {
  return updateRoutingPolicy(
    (previous) => ({ ...previous, groups: policy.groups }),
    expectedPolicyVersion
  );
}

export function saveDestinationAccess(
  clientId: number,
  lists: DestinationAccess,
  expectedPolicyVersion?: string
) {
  return updateRoutingPolicy((previous, ids) => {
    if (!ids.has(clientId)) {
      throw createError({ statusCode: 404, statusMessage: 'Client not found' });
    }
    const access = (previous.access ?? []).filter(
      (entry) => entry.clientId !== clientId
    );
    if (lists.allow.length || lists.deny.length)
      access.push({ clientId, ...lists });
    return { groups: previous.groups, access };
  }, expectedPolicyVersion);
}

export function updateWithRoutingFirewallGuard<T>(update: () => Promise<T>) {
  if (!directory) return update();
  return serialized(async () => {
    requireSyncedPeers();
    const { policy, desired: request, applied, blockAll } = await loadPolicy();
    const status = (await readJson('status.json')) as {
      revision?: string;
      state?: string;
    } | null;
    if (
      blockAll ||
      policy.groups.some((group) => group.clients.length) ||
      Boolean(policy.access?.length) ||
      applied?.groups.length ||
      applied?.access?.length ||
      (request &&
        (request.groups.length ||
          request.access?.length ||
          applied?.revision !== request.revision ||
          status?.revision !== request.revision ||
          status.state !== 'applied'))
    ) {
      throw createError({
        statusCode: 409,
        statusMessage:
          'Clear routing assignments and destination lists before enabling per-client firewall',
      });
    }
    return update();
  });
}
