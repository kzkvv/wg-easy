import { beforeEach, expect, test, vi } from 'vitest';

import enableClient from '#server/api/client/[clientId]/enable.post';

const { peer, toggle, enterQueue, assertRoutingPeerSources } = vi.hoisted(
  () => ({
    peer: { id: 1, enabled: false, expiresAt: null as string | null },
    toggle: vi.fn(),
    enterQueue: vi.fn(),
    assertRoutingPeerSources: vi.fn(),
  })
);

vi.mock('h3', async (importOriginal) => ({
  ...(await importOriginal<typeof import('h3')>()),
  getValidatedRouterParams: async () => ({ clientId: 1 }),
}));
vi.mock('#server/utils/Database', () => ({
  default: { clients: { get: async () => ({ ...peer }), toggle } },
}));
vi.mock('#server/utils/WireGuard', () => ({
  default: {
    saveConfig: async (change: () => Promise<void>) => {
      enterQueue();
      await change();
    },
  },
}));
vi.mock('#server/utils/handler', () => ({
  definePermissionEventHandler: (
    _resource: string,
    _action: string,
    handler: () => Promise<unknown>
  ) => handler,
}));
vi.mock('#server/utils/types', () => ({ validateZod: vi.fn() }));
vi.mock('#db/repositories/client/types', () => ({ ClientGetSchema: {} }));
vi.mock('#server/utils/routingPolicy', () => ({ assertRoutingPeerSources }));

beforeEach(() => {
  peer.expiresAt = null;
  toggle.mockReset();
  enterQueue.mockReset();
  assertRoutingPeerSources.mockReset();
});

test('refuses to enable a peer that expired while waiting for the queue', async () => {
  enterQueue.mockImplementation(() => {
    peer.expiresAt = '2000-01-01T00:00:00Z';
  });
  const invoke = () =>
    enableClient({ checkPermissions: vi.fn() } as Parameters<
      typeof enableClient
    >[0]);
  await expect(invoke()).rejects.toMatchObject({ statusCode: 422 });
  expect(toggle).not.toHaveBeenCalled();
  expect(assertRoutingPeerSources).not.toHaveBeenCalled();

  enterQueue.mockReset();
  peer.expiresAt = null;
  await expect(invoke()).resolves.toEqual({ success: true });
  expect(toggle).toHaveBeenCalledWith(1, true);
});
