import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';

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
import { routingStatusSchema, type RoutingWrite } from '#shared/routing/editor';
import {
  accessDestination,
  accessPendingChain,
  accessPendingTable,
  asCidr,
  bootstrapAccessChain,
  bootstrapTable,
  pendingPolicySnapshot,
  requestSources,
  recoveryBarrierRevision,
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
let peerSyncState: 'ready' | 'pending' | 'failed' = 'ready';
let routingQuarantined = false;
const policyTooLargeMessage = 'Routing policy is too large';
// Runtime revisions hash the compiled rules, which can stay the same when the
// document grows. The sidecar must not release quarantine for an older request.
const quarantineRevision = createHash('sha256')
  .update('wg-easy oversized routing policy quarantine')
  .digest('hex');
const quarantineSources = ['0.0.0.0/0', '::/0'];
const peerSyncMessage =
  'WireGuard configuration is out of sync. Restart the interface before changing routing.';
const pendingPeerChanges = new Set<string>();
const pendingPeerMarks = new Set<string>();

function finishPeerSync() {
  pendingPeerChanges.clear();
  pendingPeerMarks.clear();
  peerSyncState = 'ready';
}

function serialized<T>(operation: () => Promise<T>) {
  const next = queue.then(operation);
  queue = next.catch(() => {});
  return next;
}

function requireSyncedPeers() {
  if (peerSyncState !== 'ready') {
    throw createError({
      statusCode: 409,
      statusMessage: peerSyncMessage,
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
  } catch (error) {
    await rm(temporary, { force: true }).catch((cleanupError) => {
      console.error('Could not remove temporary routing record', cleanupError);
    });
    throw error;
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

async function readRoutingStatus() {
  const parsed = routingStatusSchema.safeParse(
    await readJson('status.json').catch(() => null)
  );
  return parsed.success ? parsed.data : null;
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

async function liveSources() {
  const wg = await Database.interfaces.get();
  return peerSources(await Database.clients.getAllPublic({}), wg.name);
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
  const { name, firewallEnabled } = await Database.interfaces.get();
  return (peers: AllocationPeer[]) => {
    const owners = peerSources(peers, name);
    assertDistinctSources(owners, protectedPeers);
    checkRequestSize(compileRuntimeRequest(policy, owners, firewallEnabled));
  };
}

function compileRuntimeRequest(
  policy: RoutingPolicy,
  owners: PeerSource[],
  firewallEnabled: boolean
): RoutingRequest {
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
  const groups = firewallEnabled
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

  return {
    version: 1,
    revision: routingRevision(groups, sourcePeers, access),
    groups,
    sourcePeers,
    ...(access.length ? { access } : {}),
    policy,
  };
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
  const validate = await routingAllocationValidator();
  if (!validate) return;
  const peers = await Database.clients.getAllPublic({});
  validate(
    peers.map((peer) => (peer.id === change.id ? { ...peer, ...change } : peer))
  );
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

class NftUpdateError extends Error {
  constructor(
    message: string,
    readonly outcomeUncertain: boolean
  ) {
    super(message);
  }
}

function applyNft(rules: string[]) {
  const result = spawnSync('nft', ['-f', '-'], {
    input: rules.join('\n') + '\n',
    encoding: 'utf8',
    timeout: 10000,
  });
  if (result.status !== 0) {
    throw new NftUpdateError(
      'Could not apply the routing ingress guard: ' +
        (result.stderr?.trim() || result.error?.message),
      result.status === null
    );
  }
}

type AccessBarrier = { revision: string; sources: string[] };

function readAccessBarrier(): AccessBarrier | undefined {
  const result = spawnSync(
    'nft',
    ['-j', 'list', 'table', 'inet', accessPendingTable],
    {
      encoding: 'utf8',
      timeout: 10000,
    }
  );
  if (result.status !== 0) {
    if (result.stderr?.includes('No such file or directory')) return;
    throw new Error(
      result.stderr?.trim() || 'Could not read the pending access barrier'
    );
  }
  type Element = string | { prefix: { addr: string; len: number } };
  const { nftables } = JSON.parse(result.stdout) as {
    nftables: Array<{ chain?: { name: string }; set?: { elem?: Element[] } }>;
  };
  const current = nftables.find(({ chain }) =>
    chain?.name.startsWith('pending_')
  );
  const revision = current?.chain?.name.slice('pending_'.length);
  if (!revision) return;
  if (!/^[a-f0-9]{64}$/.test(revision)) {
    throw new Error('Invalid pending access revision');
  }
  return {
    revision,
    sources: nftables.flatMap(({ set }) =>
      (set?.elem ?? []).map((element) =>
        typeof element === 'string'
          ? element
          : element.prefix.addr + '/' + element.prefix.len
      )
    ),
  };
}

async function installAccessBarrier(
  next: RoutingRequest,
  prior: Array<RoutingRequest | null>,
  owners: PeerSource[],
  reconcileOwners = false,
  carried = readAccessBarrier()?.sources ?? []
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
      if (!isDeepStrictEqual(effective.get(id), previous.get(id))) {
        changed.add(id);
      }
    }
  }
  // Publication can overtake release of a previously committed snapshot.
  // Carry staged addresses forward, but after a kernel sync retain them only
  // where a live owner still has an accepted or proposed access policy.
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
  if (pending.length || carried.length) {
    writeAccessBarrier(wg.name, next.revision, pending);
  }
}

function writeAccessBarrier(
  interfaceName: string,
  revision: string,
  pending: string[]
) {
  if (!pending.length) {
    applyNft(['destroy table inet ' + accessPendingTable]);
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
        interfaceName +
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
      accessPendingChain(revision) +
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

function requestTooLarge(request: RoutingRequest) {
  const parsed = routingRequestSchema.safeParse(request);
  if (!parsed.success) {
    if (
      parsed.error.issues.every(
        (issue) => issue.code === 'too_big' && issue.origin === 'array'
      )
    )
      return true;
    throw parsed.error;
  }
  return (
    Buffer.byteLength(JSON.stringify(request) + '\n') > routingRequestMaxBytes
  );
}

function checkRequestSize(next: RoutingRequest) {
  if (requestTooLarge(next)) {
    throw createError({
      statusCode: 413,
      statusMessage: policyTooLargeMessage,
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
    if (sync) peerSyncState = 'pending';
    const [wg, clients] = await Promise.all([
      Database.interfaces.get(),
      Database.clients.getAllPublic({}),
    ]);
    const peers = new Set(clients.map((peer) => peer.id));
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
    const owners = peerSources(clients, wg.name);
    const next = compileRuntimeRequest(cleaned, owners, wg.firewallEnabled);
    if (requestTooLarge(next)) {
      // Current allocations are checked before commit. Historical rows can
      // still exceed the limit. Keep the guard installed while syncing removals.
      writeAccessBarrier(wg.name, quarantineRevision, quarantineSources);
      routingQuarantined = true;
      if (sync) {
        await sync();
        finishPeerSync();
      }
      return result;
    }
    const barrier = readAccessBarrier();
    const recoveringQuarantine =
      routingQuarantined || barrier?.revision === quarantineRevision;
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
    const accessPrior = [state.applied, state.desired];
    if (!recoveringQuarantine) {
      await installAccessBarrier(
        next,
        accessPrior,
        sync ? [...previousOwners, ...owners] : owners,
        !sync,
        barrier?.sources ?? []
      );
    }
    await installIngressGuard(next, owners);
    const accessInUse = Boolean(
      next.access?.length ||
      state.applied?.access?.length ||
      state.desired?.access?.length
    );
    if (!state.blockAll && !accessInUse && !recoveringQuarantine)
      await writeJson('request.json', next);
    // Do not release a changed access policy while previous WireGuard owners
    // are still in the kernel.
    if (sync) {
      await sync();
      await installIngressGuard(next, owners, false);
      if (!recoveringQuarantine)
        await installAccessBarrier(next, accessPrior, owners, true);
    }
    if (!state.blockAll && (accessInUse || recoveringQuarantine)) {
      if (recoveringQuarantine) {
        writeAccessBarrier(
          wg.name,
          recoveryBarrierRevision(next),
          quarantineSources
        );
      }
      await writeJson('request.json', next);
      routingQuarantined = false;
    }
    if (sync) finishPeerSync();
    return result;
  };
  if (!directory) return refresh();
  return serialized(async () => {
    try {
      return await refresh();
    } catch (error) {
      if (peerSyncState === 'pending') peerSyncState = 'failed';
      throw error;
    }
  });
}

function routingPolicyVersion(policy: RoutingPolicy) {
  return createHash('sha256').update(JSON.stringify(policy)).digest('hex');
}

export async function getRoutingPolicy() {
  const [{ policy, blockAll, desired, applied }, peers, wg, savedStatus] =
    await Promise.all([
      loadPolicy(),
      Database.clients.getAllPublic({}),
      Database.interfaces.get(),
      readRoutingStatus(),
    ]);
  let status = savedStatus;
  if (blockAll) {
    status = {
      revision: '',
      state: 'error',
      message: 'No valid routing policy could be recovered',
    };
  } else if (peerSyncState === 'failed') {
    status = {
      revision: desired?.revision ?? '',
      state: 'error',
      message: peerSyncMessage,
    };
  } else if (routingQuarantined) {
    status = {
      revision: desired?.revision ?? '',
      state: 'error',
      message: policyTooLargeMessage,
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
    const assigned = protectedPeerIds(policy);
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
    const owners = peerSources(peers, wg.name);
    assertDistinctSources(owners, new Set(assigned));
    const next = compileRuntimeRequest(policy, owners, wg.firewallEnabled);
    checkRequestSize(next);
    const previousBarrier = readAccessBarrier();
    const recoveringQuarantine =
      routingQuarantined || previousBarrier?.revision === quarantineRevision;
    let ingressStarted = false;
    let ingressInstalled = false;
    try {
      if (recoveringQuarantine) {
        // The companion releases this barrier only for the repaired snapshot.
        writeAccessBarrier(
          wg.name,
          recoveryBarrierRevision(next),
          quarantineSources
        );
      } else {
        await installAccessBarrier(
          next,
          [state.desired, state.applied],
          owners,
          false,
          previousBarrier?.sources ?? []
        );
      }
      ingressStarted = true;
      await installIngressGuard(next, owners, false);
      ingressInstalled = true;
      await writeJson('request.json', next);
    } catch (error) {
      try {
        // nft applies the ingress update atomically. After a rejected update,
        // the earlier rules still run and only the staged barrier needs undoing.
        if (
          ingressInstalled ||
          (ingressStarted &&
            error instanceof NftUpdateError &&
            error.outcomeUncertain)
        ) {
          const previous = compileRuntimeRequest(
            state.policy,
            owners,
            wg.firewallEnabled
          );
          await installIngressGuard(previous, owners, false);
        }
        if (recoveringQuarantine) {
          writeAccessBarrier(wg.name, quarantineRevision, quarantineSources);
        } else {
          writeAccessBarrier(
            wg.name,
            previousBarrier?.revision ?? '',
            previousBarrier?.sources ?? []
          );
        }
      } catch (rollbackError) {
        peerSyncState = 'failed';
        throw new AggregateError(
          [error, rollbackError],
          'Could not publish routing policy or restore its guards',
          { cause: rollbackError }
        );
      }
      throw error;
    }
    routingQuarantined = false;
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
    const status = await readRoutingStatus();
    if (
      blockAll ||
      routingQuarantined ||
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
