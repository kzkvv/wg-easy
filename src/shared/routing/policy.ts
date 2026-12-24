import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

import { z } from 'zod';

const legacyPolicyMark = '0x776702';
const peerMarkBase = 0x80000000;

export function routingPeerMark(peerId: number | undefined) {
  return peerId === undefined
    ? legacyPolicyMark
    : '0x' + (peerMarkBase + peerId).toString(16);
}
export const routingRequestMaxBytes = 4_000_000;

const exits = z.enum(['NL', 'BY']);
const ruleKind = z.enum(['domain', 'suffix', 'mask', 'regex', 'ip', 'any']);

export function asCidr(value: string) {
  const [address, prefix, ...extra] = value.split('/');
  if (!address || address.includes('%') || extra.length) return null;
  const family = isIP(address);
  if (!family) return null;
  const max = family === 4 ? 32 : 128;
  if (prefix === undefined) return address + '/' + max;
  if (!/^\d{1,3}$/.test(prefix) || Number(prefix) > max) return null;
  return address + '/' + Number(prefix);
}

export function sourceFamily(source: string) {
  return isIP(source.split('/')[0] ?? '');
}

const sourceSchema = z.string().refine((source) => asCidr(source) !== null);

export function accessDestination(value: string) {
  const cidr = asCidr(value);
  if (cidr) return { cidr };
  if (/[\s\\/?#%@:*]/.test(value)) return null;
  const domain = domainToASCII(value.replace(/\.$/, '')).toLowerCase();
  if (
    isIP(domain) ||
    domain.length > 253 ||
    !domain
      .split('.')
      .every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
  )
    return null;
  return { domain };
}

const accessEntry = z
  .string()
  .trim()
  .min(1)
  .max(253)
  .refine((value) => accessDestination(value) !== null, {
    message: 'routing.access.invalidEntry',
  });
const accessFields = {
  deny: z.array(accessEntry).max(128),
  allow: z.array(accessEntry).max(128),
};
export const destinationAccessSchema = z.strictObject(accessFields);
export type DestinationAccess = z.infer<typeof destinationAccessSchema>;

const accessIp = z.array(
  z.string().refine((source) => asCidr(source) !== null)
);
const accessMatch = z.strictObject({
  domains: z.array(
    z
      .string()
      .max(253)
      .refine((value) => accessDestination(value)?.domain === value)
  ),
  ips: accessIp,
});
const runtimeAccess = z.strictObject({
  peerId: z
    .number()
    .int()
    .positive()
    .max(peerMarkBase - 1),
  sources: z.array(sourceSchema).min(1).max(512),
  deny: accessMatch,
  allow: accessMatch,
  outsideAllowedIps: accessIp,
});

export function hasDomainAccess(policy: z.infer<typeof runtimeAccess>) {
  return policy.deny.domains.length > 0 || policy.allow.domains.length > 0;
}

function validRuleValue(rule: {
  kind: z.infer<typeof ruleKind>;
  value: string;
}) {
  const { kind, value } = rule;
  switch (kind) {
    case 'any':
      return value === '';
    case 'ip':
      return asCidr(value) !== null;
    case 'domain':
    case 'suffix': {
      if (/[\s\\/?#%@:*]/.test(value)) return false;
      const domain = domainToASCII(value.replace(/^\./, '').replace(/\.$/, ''));
      return (
        domain.length <= 253 &&
        domain
          .split('.')
          .every((label) =>
            /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)
          )
      );
    }
    case 'mask':
      return /^[a-zA-Z0-9*?.-]+$/.test(value);
    case 'regex':
      // sing-box validates the expression using Go's regex syntax.
      return value.length > 0;
  }
}

const rule = z
  .strictObject({
    kind: ruleKind,
    value: z.string().trim().max(253),
    exit: exits,
    network: z.enum(['any', 'tcp', 'udp']),
    port: z.number().int().min(1).max(65535).nullable(),
  })
  .refine(validRuleValue, { path: ['value'], message: 'Invalid match value' });

const groupFields = {
  name: z.string().trim().min(1).max(80),
  defaultExit: exits,
  rules: z.array(rule).max(100),
};

const adminGroup = z.strictObject({
  ...groupFields,
  clients: z.array(z.number().int().positive()).max(256),
});

const runtimeGroup = z.strictObject({
  ...groupFields,
  sources: z.array(sourceSchema).min(1).max(512),
});

function distinct<T>(values: T[]) {
  return new Set(values).size === values.length;
}

export const routingPolicySchema = z
  .strictObject({
    groups: z.array(adminGroup).max(24),
    access: z
      .array(
        z.strictObject({
          clientId: z.number().int().positive(),
          ...accessFields,
        })
      )
      .max(512)
      .optional(),
  })
  .refine(
    (data) => distinct((data.access ?? []).map(({ clientId }) => clientId)),
    {
      path: ['access'],
      message: 'Each client can have only one destination policy',
    }
  )
  .refine((data) => distinct(data.groups.flatMap((group) => group.clients)), {
    path: ['groups'],
    message: 'Each client can belong to only one routing group',
  });

export const routingRequestSchema = z
  .strictObject({
    version: z.literal(1),
    revision: z.string().regex(/^[a-f0-9]{64}$/),
    groups: z.array(runtimeGroup).max(24),
    policy: routingPolicySchema.optional(),
    access: z.array(runtimeAccess).max(512).optional(),
    sourcePeers: z
      .record(
        sourceSchema,
        z
          .number()
          .int()
          .positive()
          .max(peerMarkBase - 1)
      )
      .optional(),
  })
  .refine((data) => distinct(data.groups.flatMap((group) => group.sources)), {
    path: ['groups'],
    message: 'Each source address can belong to only one routing group',
  })
  .refine(
    ({ groups, sourcePeers, access }) => {
      if (!sourcePeers) return !access?.length;
      const sources = new Set([
        ...groups.flatMap((group) => group.sources),
        ...(access ?? []).flatMap((rule) => rule.sources),
      ]);
      return (
        sources.size === Object.keys(sourcePeers).length &&
        [...sources].every((source) => Object.hasOwn(sourcePeers, source)) &&
        distinct((access ?? []).map(({ peerId }) => peerId)) &&
        distinct((access ?? []).flatMap(({ sources }) => sources)) &&
        (access ?? []).every((rule) =>
          rule.sources.every((source) => sourcePeers[source] === rule.peerId)
        )
      );
    },
    {
      path: ['sourcePeers'],
      message: 'Source peer IDs must cover exactly the assigned addresses',
    }
  );

export type RoutingPolicy = z.infer<typeof routingPolicySchema>;
export type RoutingGroup = RoutingPolicy['groups'][number];
export type RoutingRule = RoutingGroup['rules'][number];
export type RoutingRequest = z.infer<typeof routingRequestSchema>;

// Edits to groups without active clients can leave the running rules unchanged.
export function pendingPolicySnapshot(
  desired: RoutingRequest | null | undefined,
  applied: RoutingRequest | null | undefined
) {
  if (
    !desired?.policy ||
    desired.revision !== applied?.revision ||
    isDeepStrictEqual(desired.policy, applied.policy)
  ) {
    return undefined;
  }
  return desired;
}

export function routingRevision(
  groups: RoutingRequest['groups'],
  sourcePeers: RoutingRequest['sourcePeers'],
  access?: RoutingRequest['access']
) {
  // Snapshots from before peer-specific marking used only the group list.
  const input = access?.length
    ? {
        groups,
        sourcePeers,
        access: access.map(
          ({ peerId, sources, deny, allow, outsideAllowedIps }) => [
            peerId,
            sources,
            [deny.domains, deny.ips],
            [allow.domains, allow.ips],
            outsideAllowedIps,
          ]
        ),
      }
    : sourcePeers
      ? { groups, sourcePeers }
      : groups;
  return createHash('sha256').update(JSON.stringify(input)).digest('hex');
}

// A repair may change only the stored document, leaving the runtime hash intact.
export function recoveryBarrierRevision(request: RoutingRequest) {
  return createHash('sha256')
    .update(JSON.stringify([request.revision, request.policy]))
    .digest('hex');
}

export function usesByExit({ groups }: RoutingRequest) {
  return groups.some(
    ({ defaultExit, rules }) =>
      defaultExit === 'BY' || rules.some(({ exit }) => exit === 'BY')
  );
}

export function requestSources(request: RoutingRequest) {
  return [
    ...new Set([
      ...request.groups.flatMap(({ sources }) => sources),
      ...(request.access ?? []).flatMap(({ sources }) => sources),
    ]),
  ];
}

export function proxySources(request: RoutingRequest) {
  return [
    ...new Set([
      ...request.groups.flatMap(({ sources }) => sources),
      ...(request.access ?? [])
        .filter(hasDomainAccess)
        .flatMap(({ sources }) => sources),
    ]),
  ];
}

export const fakeIpv4 = '198.18.0.0/15';
export const fakeIpv6 = 'fc00::/18';
export const accessPendingTable = 'wg_easy_access_pending';
export const bootstrapTable = 'wg_easy_bootstrap';
export function bootstrapAccessChain(revision: string) {
  return 'access_' + revision;
}
export function accessPendingChain(revision: string) {
  return 'pending_' + revision;
}
