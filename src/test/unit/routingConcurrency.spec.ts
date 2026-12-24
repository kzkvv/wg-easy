import { spawnSync } from 'node:child_process';
import {
  mkdir,
  mkdtemp,
  readFile,
  rename,
  rm,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { expect, onTestFinished, test, vi } from 'vitest';

import {
  pendingPolicySnapshot,
  routingRequestSchema,
  routingRevision,
  type RoutingPolicy,
} from '#shared/routing/policy';

const testPeer = vi.hoisted(() => {
  const serverAllowedIps: string[] = [];
  return {
    id: 1,
    enabled: false,
    interfaceId: 'wg0',
    ipv4Address: '192.0.2.2',
    ipv6Address: '2001:db8::2',
    serverAllowedIps,
  };
});

const requestBudget = vi.hoisted(() => ({ bytes: 4_000_000 }));

vi.mock('#shared/routing/policy', async (importOriginal) => ({
  ...(await importOriginal<typeof import('#shared/routing/policy')>()),
  get routingRequestMaxBytes() {
    return requestBudget.bytes;
  },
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
    testPeer.ipv4Address = '192.0.2.2';
    testPeer.serverAllowedIps.length = 0;
    requestBudget.bytes = 4_000_000;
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
  const groups = routingRequestSchema.shape.groups.parse([
    { name: 'Running', defaultExit: 'NL', rules: [], sources: ['192.0.2.2'] },
  ]);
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

test('keeps the editor readable when the sidecar status has an invalid shape', async () => {
  const {
    directory,
    getRoutingPolicy,
    saveRoutingPolicy,
    updateWithRoutingFirewallGuard,
  } = await setup();
  const saved = await saveRoutingPolicy(policy());
  const statusPath = join(directory, 'status.json');
  await writeFile(
    statusPath,
    JSON.stringify({ revision: saved.revision, state: 'unknown' })
  );
  expect(await getRoutingPolicy()).toMatchObject({
    policyVersion: saved.policyVersion,
    status: null,
  });

  await writeFile(statusPath, '[');
  const update = vi.fn(async () => 'enabled');
  await expect(updateWithRoutingFirewallGuard(update)).rejects.toMatchObject({
    statusCode: 409,
  });
  expect(update).not.toHaveBeenCalled();
});

test('restores the access barrier if ingress installation fails before publication', async () => {
  const { directory, saveRoutingPolicy, saveDestinationAccess } = await setup();
  testPeer.enabled = true;
  const initial = await saveRoutingPolicy(policy());
  const path = join(directory, 'request.json');
  const previous = await readFile(path, 'utf8');
  await writeFile(join(directory, 'applied.json'), previous);

  let ingressAvailable = false;
  const command = vi.mocked(spawnSync);
  command.mockImplementation((_bin, _args, options) => {
    const input = String(
      (options as { input?: string } | undefined)?.input ?? ''
    );
    if (
      !ingressAvailable &&
      input.includes('table inet wg_easy_eligibility {')
    ) {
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
  ingressAvailable = true;
  await expect(
    saveDestinationAccess(1, lists, initial.policyVersion)
  ).resolves.toMatchObject({ revision: expect.any(String) });
});

test('restores ingress if the nft update finishes with an uncertain outcome', async () => {
  const { directory, saveRoutingPolicy } = await setup();
  testPeer.enabled = true;
  const command = vi.mocked(spawnSync);
  const group = { ...policy('Running').groups[0]!, clients: [1] };
  const saved = await saveRoutingPolicy({ groups: [group] });
  const desired = join(directory, 'request.json');
  const previous = await readFile(desired, 'utf8');
  const previousGuard = command.mock.lastCall?.[2];
  expect(previousGuard).toEqual(
    expect.objectContaining({ input: expect.stringContaining('daddr !=') })
  );

  command.mockImplementationOnce(
    () =>
      ({ status: 0, stdout: '{"nftables":[]}' }) as ReturnType<typeof spawnSync>
  );
  command.mockImplementationOnce(
    () =>
      ({
        status: null,
        error: new Error('ingress completion unknown'),
      }) as ReturnType<typeof spawnSync>
  );
  await expect(
    saveRoutingPolicy(policy(), saved.policyVersion)
  ).rejects.toThrow('ingress completion unknown');

  expect(command.mock.calls.at(-2)?.[2]).toEqual(previousGuard);
  expect(await readFile(desired, 'utf8')).toBe(previous);
});

test('checks expanded access rules before an enabled peer or allocation can commit', async () => {
  const {
    assertRoutingPeerSources,
    routingAllocationValidator,
    saveDestinationAccess,
  } = await setup();
  await saveDestinationAccess(1, { allow: ['2001:db8::1'], deny: [] });
  // Apply a smaller budget to exercise the production check without compiling
  // thousands of test prefixes. The disabled peer's document itself still fits.
  requestBudget.bytes = 800;
  const enabled = { ...testPeer, enabled: true };
  await expect(assertRoutingPeerSources(enabled)).rejects.toMatchObject({
    statusCode: 413,
  });
  const validate = await routingAllocationValidator();
  expect(() => validate?.([enabled])).toThrow('Routing policy is too large');
  expect(() => validate?.([testPeer])).not.toThrow();
});

test('restores only the pre-existing barrier when saving over an unrelated pending revision fails', async () => {
  const { directory, saveRoutingPolicy, saveDestinationAccess } = await setup();
  testPeer.enabled = true;
  await saveRoutingPolicy(policy());
  const path = join(directory, 'request.json');
  await writeFile(join(directory, 'applied.json'), await readFile(path));
  const pending = await saveRoutingPolicy({
    groups: [
      {
        name: 'Pending',
        clients: [1],
        defaultExit: 'NL',
        rules: [
          {
            kind: 'regex',
            value: '(?<=a)b',
            exit: 'BY',
            network: 'any',
            port: null,
          },
        ],
      },
    ],
  });
  const previous = await readFile(path, 'utf8');
  const batches: string[] = [];
  let failed = false;
  const command = vi.mocked(spawnSync);
  command.mockImplementation((_bin, _args, options) => {
    const input = String(
      (options as { input?: string } | undefined)?.input ?? ''
    );
    batches.push(input);
    if (!failed && input.includes('table inet wg_easy_eligibility {')) {
      failed = true;
      return { status: 1, stderr: 'ingress unavailable' } as ReturnType<
        typeof spawnSync
      >;
    }
    const stdout = JSON.stringify({
      nftables: [
        { chain: { name: 'pending_' + pending.revision } },
        {
          set: {
            elem: failed
              ? ['192.0.2.40', testPeer.ipv4Address]
              : ['192.0.2.40'],
          },
        },
      ],
    });
    return { status: 0, stdout } as ReturnType<typeof spawnSync>;
  });
  await expect(
    saveDestinationAccess(1, { deny: ['192.0.2.30'], allow: [] })
  ).rejects.toThrow('ingress unavailable');
  const restored = batches.at(-1);
  expect(restored).toContain('pending_' + pending.revision);
  expect(restored).toContain('192.0.2.40');
  expect(restored).not.toContain(testPeer.ipv4Address);
  expect(await readFile(path, 'utf8')).toBe(previous);
});

test('marks routing out of sync when publication fails after peer synchronization', async () => {
  const {
    directory,
    saveDestinationAccess,
    saveRoutingPolicy,
    refreshRoutingPolicy,
    getRoutingPolicy,
  } = await setup();
  testPeer.enabled = true;
  const initial = await saveDestinationAccess(1, {
    deny: ['192.0.2.30'],
    allow: [],
  });
  const desired = join(directory, 'request.json');
  const record = await readFile(desired);
  await writeFile(join(directory, 'applied.json'), record);
  await writeFile(
    join(directory, 'status.json'),
    JSON.stringify({ revision: initial.revision, state: 'applied' })
  );

  const sync = vi.fn(async () => {
    await rename(desired, join(directory, 'request.saved'));
    await mkdir(desired);
  });
  await expect(
    refreshRoutingPolicy(sync, async () => {
      testPeer.ipv4Address = '192.0.2.3';
    })
  ).rejects.toThrow();
  expect(sync).toHaveBeenCalledOnce();
  await rm(desired, { recursive: true });
  await rename(join(directory, 'request.saved'), desired);

  expect((await getRoutingPolicy()).status?.state).toBe('error');
  await expect(saveRoutingPolicy(policy())).rejects.toMatchObject({
    statusCode: 409,
  });

  await refreshRoutingPolicy(async () => {});
  const repaired = routingRequestSchema.parse(
    JSON.parse(await readFile(desired, 'utf8'))
  );
  expect(repaired.sourcePeers).toHaveProperty(['192.0.2.3'], 1);
  expect(repaired.revision).not.toBe(initial.revision);
  expect((await getRoutingPolicy()).status).toBeNull();
});

test('keeps management available when older peer data expands beyond the startup budget', async () => {
  const {
    directory,
    saveDestinationAccess,
    refreshRoutingPolicy,
    getRoutingPolicy,
  } = await setup();
  const saved = await saveDestinationAccess(1, {
    allow: ['2001:db8::1'],
    deny: [],
  });
  const desired = join(directory, 'request.json');
  const previous = await readFile(desired, 'utf8');
  testPeer.enabled = true;
  requestBudget.bytes = 800;

  await expect(refreshRoutingPolicy()).resolves.toBeUndefined();
  expect(await readFile(desired, 'utf8')).toBe(previous);
  expect(vi.mocked(spawnSync)).toHaveBeenLastCalledWith(
    'nft',
    ['-f', '-'],
    expect.objectContaining({
      input: expect.stringMatching(/0\.0\.0\.0\/0[\s\S]*::\/0/),
    })
  );
  expect((await getRoutingPolicy()).status).toMatchObject({
    state: 'error',
    message: 'Routing policy is too large',
  });

  await saveDestinationAccess(1, { allow: [], deny: [] }, saved.policyVersion);
  expect((await getRoutingPolicy()).status).toBeNull();
});

test('syncs peer changes under quarantine even when a historical document still exceeds the budget', async () => {
  const {
    directory,
    getRoutingPolicy,
    refreshRoutingPolicy,
    saveRoutingPolicy,
  } = await setup();
  testPeer.enabled = true;
  const saved = await saveRoutingPolicy(policy('A historical inactive group'));
  const desired = join(directory, 'request.json');
  const previous = await readFile(desired, 'utf8');
  await writeFile(join(directory, 'applied.json'), previous);
  requestBudget.bytes = Buffer.byteLength(previous) - 1;

  await refreshRoutingPolicy();
  const barrier = vi.mocked(spawnSync).mock.lastCall?.[2];
  expect(barrier).toEqual(
    expect.objectContaining({ input: expect.stringContaining('0.0.0.0/0') })
  );
  expect(barrier).not.toEqual(
    expect.objectContaining({
      input: expect.stringContaining('pending_' + saved.revision),
    })
  );

  const sync = vi.fn(async () => {
    expect(testPeer.enabled).toBe(false);
  });
  await refreshRoutingPolicy(sync, async () => {
    testPeer.enabled = false;
  });
  expect(sync).toHaveBeenCalledOnce();
  expect(await readFile(desired, 'utf8')).toBe(previous);
  expect((await getRoutingPolicy()).status?.message).toBe(
    'Routing policy is too large'
  );

  const repaired = await saveRoutingPolicy(policy(), saved.policyVersion);
  expect(repaired.revision).toBe(saved.revision);
  expect((await getRoutingPolicy()).policy).toEqual(policy());
});

test(
  'quarantines an older routing group that exceeds the compiled source limit',
  { timeout: 15_000 },
  async () => {
    const {
      assertRoutingPeerSources,
      getRoutingPolicy,
      refreshRoutingPolicy,
      saveRoutingPolicy,
    } = await setup();
    const group = { ...policy('Legacy').groups[0]!, clients: [1] };
    await saveRoutingPolicy({ groups: [group] });
    // Distinct hosts, none covered by any of the other entries.
    const serverAllowedIps = Array.from(
      { length: 512 },
      (_, index) => `2001:db8:1::${(index + 1).toString(16)}/128`
    );
    await expect(
      assertRoutingPeerSources({ ...testPeer, enabled: true, serverAllowedIps })
    ).rejects.toMatchObject({ statusCode: 413 });

    testPeer.enabled = true;
    testPeer.serverAllowedIps.push(...serverAllowedIps);
    await refreshRoutingPolicy();
    expect((await getRoutingPolicy()).status).toMatchObject({
      state: 'error',
      message: 'Routing policy is too large',
    });
    await saveRoutingPolicy(policy());
    expect((await getRoutingPolicy()).status).toBeNull();
  }
);

test('rolls back a pending barrier whose installation timed out before ingress', async () => {
  const { directory, saveRoutingPolicy, saveDestinationAccess } = await setup();
  testPeer.enabled = true;
  const initial = await saveRoutingPolicy(policy());
  const path = join(directory, 'request.json');
  const previous = await readFile(path, 'utf8');
  const command = vi.mocked(spawnSync);
  command.mockClear();
  command.mockImplementationOnce(
    () =>
      ({
        status: 0,
        stdout: '{"nftables":[]}',
      }) as ReturnType<typeof spawnSync>
  );
  command.mockImplementationOnce(
    () =>
      ({
        status: null,
        error: new Error('pending completion unknown'),
      }) as ReturnType<typeof spawnSync>
  );

  const lists = { deny: ['192.0.2.30'], allow: [] };
  await expect(
    saveDestinationAccess(1, lists, initial.policyVersion)
  ).rejects.toThrow('pending completion unknown');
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

test('a failed quarantine handoff leaves the original document retryable', async () => {
  const {
    directory,
    refreshRoutingPolicy,
    saveRoutingPolicy,
    getRoutingPolicy,
  } = await setup();
  const original = await saveRoutingPolicy(policy('Oversized inactive group'));
  const desired = join(directory, 'request.json');
  const previous = await readFile(desired, 'utf8');
  requestBudget.bytes = Buffer.byteLength(previous) - 1;
  await refreshRoutingPolicy();
  const command = vi.mocked(spawnSync);
  let reject = true;
  command.mockImplementation((_bin, _args, options) => {
    const input = String(
      (options as { input?: string } | undefined)?.input ?? ''
    );
    if (reject && input.includes('chain pending_')) {
      reject = false;
      return { status: 1, stderr: 'handoff unavailable' } as ReturnType<
        typeof spawnSync
      >;
    }
    return { status: 0, stdout: '{"nftables":[]}' } as ReturnType<
      typeof spawnSync
    >;
  });
  await expect(
    saveRoutingPolicy(policy(), original.policyVersion)
  ).rejects.toThrow('handoff unavailable');
  expect(await readFile(desired, 'utf8')).toBe(previous);
  expect((await getRoutingPolicy()).policyVersion).toBe(original.policyVersion);
  const repaired = await saveRoutingPolicy(policy(), original.policyVersion);
  expect(repaired.revision).toBe(original.revision);
  expect(repaired.policyVersion).not.toBe(original.policyVersion);
});

test('leaves an unchanged ACL usable when an unrelated route is still pending', async () => {
  const {
    directory,
    saveDestinationAccess,
    saveRoutingPolicy,
    refreshRoutingPolicy,
  } = await setup();
  testPeer.enabled = true;
  await saveDestinationAccess(1, { deny: ['deny.example'], allow: [] });
  const desired = join(directory, 'request.json');
  await writeFile(join(directory, 'applied.json'), await readFile(desired));

  const command = vi.mocked(spawnSync);
  command.mockClear();
  await saveRoutingPolicy(policy('Other draft'));
  await refreshRoutingPolicy();
  expect(command).not.toHaveBeenCalledWith(
    'nft',
    ['-f', '-'],
    expect.objectContaining({
      input: expect.stringContaining('chain pending_'),
    })
  );
});
