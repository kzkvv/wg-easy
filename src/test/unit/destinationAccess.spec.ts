import { createHash } from 'node:crypto';

import { describe, expect, test } from 'vitest';

import {
  accessDestination,
  destinationAccessSchema,
  routingRequestSchema,
  routingRevision,
} from '../../shared/routing/policy';

describe('destination access policy', () => {
  test('accepts host addresses, prefixes and normalized exact DNS names', () => {
    expect(accessDestination('192.0.2.4')).toEqual({ cidr: '192.0.2.4/32' });
    expect(accessDestination('2001:db8::8')).toEqual({
      cidr: '2001:db8::8/128',
    });
    expect(accessDestination('2001:db8::/32')).toEqual({
      cidr: '2001:db8::/32',
    });
    expect(accessDestination('MÜNCHEN.example.')).toEqual({
      domain: 'xn--mnchen-3ya.example',
    });
    expect(destinationAccessSchema.parse({ allow: [], deny: [] })).toEqual({
      allow: [],
      deny: [],
    });
  });

  test('rejects loose IP syntax, zones, URLs and domain patterns', () => {
    for (const value of [
      '256.1.1.1',
      '192.0.2',
      '::1%lo',
      '192.0.2.1/33',
      '*.example.test',
      'https://example.test',
    ]) {
      expect(
        destinationAccessSchema.safeParse({ allow: [value], deny: [] }).success
      ).toBe(false);
    }
  });

  test('keeps legacy revision hashes and includes access in new revisions', () => {
    const groups = [
      {
        name: 'Group',
        defaultExit: 'NL' as const,
        rules: [],
        sources: ['192.0.2.4'],
      },
    ];
    const owners = { '192.0.2.4': 1 };
    const digest = (value: unknown) =>
      createHash('sha256').update(JSON.stringify(value)).digest('hex');
    expect(routingRevision(groups, undefined)).toBe(digest(groups));
    expect(routingRevision(groups, owners, [])).toBe(
      digest({ groups, sourcePeers: owners })
    );
    const access = [
      {
        peerId: 1,
        sources: ['192.0.2.4'],
        allow: { ips: [], domains: [] },
        deny: { ips: ['10.0.0.0/8'], domains: [] },
        outsideAllowedIps: [],
      },
    ];
    const revision = routingRevision([], owners, access);
    const request = {
      version: 1,
      revision,
      groups: [],
      sourcePeers: owners,
      access,
    };
    expect(revision).not.toBe(routingRevision([], owners));
    const parsed = routingRequestSchema.parse(
      JSON.parse(JSON.stringify(request))
    );
    expect(
      routingRevision(parsed.groups, parsed.sourcePeers, parsed.access)
    ).toBe(revision);
    expect(
      routingRequestSchema.safeParse({
        ...request,
        sourcePeers: { '192.0.2.4': 2 },
      }).success
    ).toBe(false);
  });
});
