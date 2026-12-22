import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { expect, onTestFinished, test, vi } from 'vitest';

import {
  pendingPolicySnapshot,
  routingRequestSchema,
  routingRevision,
  type RoutingPolicy,
} from '#shared/routing/policy';

const testPeer = vi.hoisted(() => ({
  id: 1,
  enabled: false,
  interfaceId: 'wg0',
  ipv4Address: '192.0.2.2',
  ipv6Address: '2001:db8::2',
  serverAllowedIps: [],
}));

vi.mock('node:child_process', () => ({
  spawnSync: vi.fn(() => ({ status: 0, stdout: '{"nftables":[]}' })),
}));

vi.mock('#server/utils/config', () => ({ WG_ENV: { DISABLE_IPV6: false } }));

vi.mock('#server/utils/Database', () => ({
  default: {
    interfaces: {
      get: async () => ({
        name: 'wg0',
        firewallEnabled: false,
        ipv4Cidr: '192.0.2.0/24',
        ipv6Cidr: '2001:db8::/64',
      }),
    },
    clients: { getAllPublic: async () => [testPeer] },
  },
}));

function policy(...names: string[]): RoutingPolicy {
  return {
    groups: names.map((name) => ({
      name,
      clients: [],
      rules: [],
      defaultExit: 'NL',
    })),
  };
}

async function setup() {
  const directory = await mkdtemp(join(tmpdir(), 'routing-concurrency-'));
  vi.stubEnv('WG_ROUTING_DIR', directory);
  onTestFinished(async () => {
    vi.unstubAllEnvs();
    vi.mocked(spawnSync).mockReset();
    testPeer.enabled = false;
    vi.resetModules();
    await rm(directory, { recursive: true, force: true });
  });
  return { directory, ...(await import('#server/utils/routingPolicy')) };
}

test('rejects an edit based on a stale routing policy', async () => {
  const { getRoutingPolicy, saveRoutingPolicy, saveDestinationAccess } =
    await setup();
  const original = await saveRoutingPolicy(policy('A', 'B'));
  const snapshot = await getRoutingPolicy();
  const version = snapshot.policyVersion;
  const [first, second] = await Promise.allSettled([
    saveRoutingPolicy(policy(' A1 ', 'B'), version),
    saveRoutingPolicy(policy('A', 'B1'), version),
  ]);
  expect(second).toMatchObject({
    status: 'rejected',
    reason: { statusCode: 409 },
  });

  const current = await getRoutingPolicy();
  expect(current.policy).toEqual(policy('A1', 'B'));
  expect(version).toBe(original.policyVersion);
  expect(current.policyVersion).toEqual(expect.any(String));
  expect(current.policyVersion).not.toBe(version);
  expect(first).toEqual({
    status: 'fulfilled',
    value: {
      revision: original.revision,
      policyVersion: current.policyVersion,
    },
  });

  vi.mocked(spawnSync).mockClear();
  const lists = { allow: ['example.com'], deny: [] };
  await expect(saveDestinationAccess(1, lists, version)).rejects.toMatchObject({
    statusCode: 409,
  });
  expect(spawnSync).not.toHaveBeenCalled();
  expect(await getRoutingPolicy()).toEqual(current);

  const saved = await saveDestinationAccess(1, lists, current.policyVersion);
  const updated = await getRoutingPolicy();
  expect(updated.policy.access).toEqual([{ clientId: 1, ...lists }]);
  expect(saved).toEqual({
    revision: original.revision,
    policyVersion: updated.policyVersion,
  });
  expect(saved.policyVersion).not.toBe(current.policyVersion);
});

test('recovers the latest policy when only its document changed', async () => {
  const { directory, getRoutingPolicy, saveRoutingPolicy } = await setup();
  const desired = join(directory, 'request.json');
  const applied = join(directory, 'applied.json');
  const read = async () =>
    routingRequestSchema.parse(JSON.parse(await readFile(desired, 'utf8')));
  const original = await saveRoutingPolicy(policy('Before'));
  const previous = await read();
  await writeFile(applied, JSON.stringify(previous));
  const status = { revision: original.revision, state: 'applied' };
  await writeFile(join(directory, 'status.json'), JSON.stringify(status));
  const saved = await saveRoutingPolicy(
    policy('After'),
    original.policyVersion
  );
  expect(saved.revision).toBe(original.revision);
  expect((await getRoutingPolicy()).status).toBeNull();

  const request = await read();
  const snapshot = pendingPolicySnapshot(request, previous);
  expect(snapshot?.policy).toEqual(policy('After'));
  expect(pendingPolicySnapshot(request, snapshot)).toBeUndefined();
  expect(
    pendingPolicySnapshot({ ...request, revision: 'other' }, previous)
  ).toBeUndefined();
  expect(
    pendingPolicySnapshot({ ...request, policy: undefined }, previous)
  ).toBeUndefined();
  await writeFile(applied, JSON.stringify(snapshot));
  expect((await getRoutingPolicy()).status).toEqual(status);
  await rm(desired);
  expect(await getRoutingPolicy()).toMatchObject({
    policy: policy('After'),
    policyVersion: saved.policyVersion,
  });
});

test('waits for the empty snapshot before enabling the legacy firewall', async () => {
  const { directory, saveRoutingPolicy, updateWithRoutingFirewallGuard } =
    await setup();
  const empty = await saveRoutingPolicy(policy());
  const desired = await readFile(join(directory, 'request.json'), 'utf8');
  const groups = [{ ...policy('Running').groups[0]!, sources: ['192.0.2.2'] }];
  const sourcePeers = { '192.0.2.2': 1 };
  const applied = join(directory, 'applied.json');
  await writeFile(
    applied,
    JSON.stringify({
      version: 1,
      revision: routingRevision(groups, sourcePeers),
      groups,
      sourcePeers,
      policy: { groups: [{ ...policy('Running').groups[0]!, clients: [1] }] },
    })
  );
  await writeFile(
    join(directory, 'status.json'),
    JSON.stringify({
      revision: empty.revision,
      state: 'applied',
    })
  );

  const update = vi.fn(async () => 'enabled');
  await expect(updateWithRoutingFirewallGuard(update)).rejects.toMatchObject({
    statusCode: 409,
  });
  expect(update).not.toHaveBeenCalled();

  await writeFile(applied, desired);
  await expect(updateWithRoutingFirewallGuard(update)).resolves.toBe('enabled');
  expect(update).toHaveBeenCalledOnce();
});

test('restores the access barrier if ingress installation fails before publication', async () => {
  const { directory, saveRoutingPolicy, saveDestinationAccess } = await setup();
  testPeer.enabled = true;
  const initial = await saveRoutingPolicy(policy());
  const path = join(directory, 'request.json');
  const previous = await readFile(path, 'utf8');
  await writeFile(join(directory, 'applied.json'), previous);

  let failed = false;
  const command = vi.mocked(spawnSync);
  command.mockImplementation((_bin, _args, options) => {
    const input = String(
      (options as { input?: string } | undefined)?.input ?? ''
    );
    if (!failed && input.includes('table inet wg_easy_eligibility {')) {
      failed = true;
      return { status: 1, stderr: 'ingress unavailable' } as ReturnType<
        typeof spawnSync
      >;
    }
    return { status: 0, stdout: '{"nftables":[]}' } as ReturnType<
      typeof spawnSync
    >;
  });
  const lists = { deny: ['192.0.2.30'], allow: [] };
  await expect(
    saveDestinationAccess(1, lists, initial.policyVersion)
  ).rejects.toThrow('ingress unavailable');
  expect(command).toHaveBeenCalledWith(
    'nft',
    ['-f', '-'],
    expect.objectContaining({
      input: expect.stringContaining('chain pending_'),
    })
  );
  expect(command).toHaveBeenLastCalledWith(
    'nft',
    ['-f', '-'],
    expect.objectContaining({
      input: 'destroy table inet wg_easy_access_pending\n',
    })
  );
  expect(await readFile(path, 'utf8')).toBe(previous);
  await expect(
    saveDestinationAccess(1, lists, initial.policyVersion)
  ).resolves.toMatchObject({ revision: expect.any(String) });
});
