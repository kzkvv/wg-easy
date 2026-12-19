import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { expect, onTestFinished, test, vi } from 'vitest';

import {
  pendingPolicySnapshot,
  routingRequestSchema,
  type RoutingPolicy,
} from '#shared/routing/policy';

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
    clients: { getAllPublic: async () => [{ id: 1, enabled: false }] },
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
