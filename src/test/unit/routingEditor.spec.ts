import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { effectScope, reactive } from 'vue';

import { useRoutingEditor } from '../../app/composables/useRoutingEditor';

import {
  decodeRoutingDocument,
  type RoutingWrite,
} from '#shared/routing/editor';

const applied = { revision: 'runtime-1', state: 'applied' } as const;
const acknowledged = { policyVersion: 'policy-2', status: applied };

function editorFor<T extends object>(draft: T) {
  const scope = effectScope();
  const write = vi
    .fn<(body: T, headers: Record<string, string>) => Promise<unknown>>()
    .mockResolvedValue({
      revision: applied.revision,
      policyVersion: 'policy-2',
    });
  const readStatus = vi
    .fn<() => Promise<unknown>>()
    .mockResolvedValue(acknowledged);
  const editor = scope.run(() =>
    useRoutingEditor(
      () => JSON.parse(JSON.stringify(draft)) as T,
      'policy-1',
      write,
      readStatus,
      (key) => key
    )
  )!;
  return { editor, write, readStatus, stop: () => scope.stop() };
}

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

it('preserves destination edits made during save', async () => {
  const draft = reactive({ deny: ['old.example'], allow: [] as string[] });
  const { editor, write, stop } = editorFor(draft);
  const response = Promise.withResolvers<RoutingWrite>();
  write.mockReturnValueOnce(response.promise);
  draft.deny.push('submitted.example');
  const save = editor.save();
  draft.deny[0] = 'new.example';
  draft.allow.push('allowed.example');
  await editor.save();
  expect(write).toHaveBeenCalledExactlyOnceWith(
    { deny: ['old.example', 'submitted.example'], allow: [] },
    { 'X-Routing-Policy-Version': 'policy-1' }
  );
  response.resolve({ revision: applied.revision, policyVersion: 'policy-2' });
  await vi.advanceTimersByTimeAsync(500);
  await save;
  expect(draft).toEqual({
    deny: ['new.example', 'submitted.example'],
    allow: ['allowed.example'],
  });
  expect(editor.dirty.value).toBe(true);
  const nextSave = editor.save();
  expect(write).toHaveBeenLastCalledWith(draft, {
    'X-Routing-Policy-Version': 'policy-2',
  });
  await vi.advanceTimersByTimeAsync(500);
  await nextSave;
  expect(editor.dirty.value).toBe(false);
  stop();
});

it('keeps later group edits visibly unsaved', async () => {
  const draft = reactive({ groups: [{ name: 'Original' }] });
  const { editor, stop } = editorFor(draft);
  draft.groups[0]!.name = 'A';
  const save = editor.save();
  await vi.advanceTimersByTimeAsync(250);
  draft.groups[0]!.name = 'B';
  await vi.advanceTimersByTimeAsync(250);
  await save;
  expect(editor.message.value).not.toBe('applied');
  expect(draft.groups[0]?.name).toBe('B');
  expect(editor.dirty.value).toBe(true);
  expect(editor.canSave.value).toBe(true);
  draft.groups[0]!.name = 'A';
  expect(editor.message.value).toBe('applied');
  expect(editor.dirty.value).toBe(false);
  stop();
});

it('shows a late acknowledgement without another write', async () => {
  const draft = reactive({ groups: ['original'] });
  const { editor, write, readStatus, stop } = editorFor(draft);
  readStatus.mockResolvedValue({ ...acknowledged, status: null });
  draft.groups.push('submitted');
  const save = editor.save();
  await vi.advanceTimersByTimeAsync(10000);
  await save;
  expect(readStatus).toHaveBeenCalledTimes(20);
  expect(editor.message.value).toBe('pending');
  expect(editor.canRefresh.value).toBe(true);
  expect(editor.canSave.value).toBe(false);
  readStatus.mockResolvedValueOnce({
    ...acknowledged,
    policyVersion: 'policy-1',
  });
  await editor.refreshStatus();
  expect(editor.message.value).toBe('pending');
  readStatus.mockResolvedValueOnce({
    ...acknowledged,
    status: { ...applied, revision: 'previous-runtime' },
  });
  await editor.refreshStatus();
  expect(editor.message.value).toBe('pending');
  readStatus.mockResolvedValueOnce(acknowledged);
  await editor.refreshStatus();
  await editor.save();
  expect(editor.message.value).toBe('applied');
  expect(editor.canRefresh.value).toBe(false);
  expect(write).toHaveBeenCalledTimes(1);
  draft.groups.push('another edit');
  expect(editor.message.value).not.toBe('applied');
  stop();
});

it.each([
  { revision: applied.revision, policyVersion: '' },
  { revision: applied.revision, policyVersion: 2 },
  '<html>Sign in</html>',
  null,
])(
  'keeps the draft and conditional retry after an unusable write: %j',
  async (body) => {
    const draft = reactive({ groups: ['original'] });
    const { editor, write, readStatus, stop } = editorFor(draft);
    write.mockResolvedValueOnce(body);
    draft.groups.push('draft');
    await editor.save();
    expect(editor.dirty.value).toBe(true);
    expect(editor.canSave.value).toBe(true);
    expect(editor.message.value).toBe('invalidWrite');
    expect(readStatus).not.toHaveBeenCalled();

    const retry = editor.save();
    expect(write).toHaveBeenLastCalledWith(draft, {
      'X-Routing-Policy-Version': 'policy-1',
    });
    await vi.advanceTimersByTimeAsync(500);
    await retry;
    expect(editor.message.value).toBe('applied');
    expect(editor.dirty.value).toBe(false);
    stop();
  }
);

it.each([
  { ...acknowledged, status: { ...applied, state: 'unknown' } },
  { ...acknowledged, status: { ...applied, message: 42 } },
  { ...acknowledged, policyVersion: 2 },
  '<html>Sign in</html>',
])(
  'can recover from an unusable status without writing again: %j',
  async (body) => {
    const draft = reactive({ groups: ['original'] });
    const { editor, write, readStatus, stop } = editorFor(draft);
    readStatus.mockResolvedValueOnce(body);
    draft.groups.push('submitted');
    const save = editor.save();
    await vi.runAllTimersAsync();
    await save;
    expect(editor.message.value).toBe('invalidStatus');
    expect(readStatus).toHaveBeenCalledTimes(1);
    expect(editor.canRefresh.value).toBe(true);
    expect(editor.dirty.value).toBe(false);

    await editor.refreshStatus();
    expect(editor.message.value).toBe('applied');
    expect(write).toHaveBeenCalledTimes(1);
    stop();
  }
);

it('keeps the previous accepted revision refreshable when a later write fails', async () => {
  const draft = reactive({ groups: ['original'] });
  const { editor, write, readStatus, stop } = editorFor(draft);
  draft.groups.push('submitted');
  readStatus.mockResolvedValue({ ...acknowledged, status: null });
  const firstSave = editor.save();
  await vi.advanceTimersByTimeAsync(10000);
  await firstSave;

  draft.groups.push('later edit');
  write.mockRejectedValueOnce(new Error('Write rejected'));
  await editor.save();
  expect(editor.message.value).toBe('Write rejected');
  expect(editor.canRefresh.value).toBe(true);
  readStatus.mockResolvedValueOnce(acknowledged);
  await editor.refreshStatus();
  expect(editor.canRefresh.value).toBe(false);
  expect(editor.canSave.value).toBe(true);
  expect(editor.dirty.value).toBe(true);
  expect(draft.groups).toEqual(['original', 'submitted', 'later edit']);
  expect(write).toHaveBeenCalledTimes(2);
  stop();
});

it('keeps the draft and its policy version after a write conflict', async () => {
  const draft = reactive({ groups: ['original'] });
  const { editor, write, readStatus, stop } = editorFor(draft);
  const conflict = Object.assign(new Error('Policy changed'), {
    statusCode: 409,
  });
  write.mockRejectedValue(conflict);
  draft.groups.push('local edit');
  await editor.save();
  expect(editor.message.value).toBe('Policy changed');
  expect(editor.dirty.value).toBe(true);
  expect(draft.groups).toEqual(['original', 'local edit']);
  expect(readStatus).not.toHaveBeenCalled();
  await editor.save();
  expect(write).toHaveBeenLastCalledWith(draft, {
    'X-Routing-Policy-Version': 'policy-1',
  });
  stop();
});

it('clears the polling timer when the editor closes', async () => {
  const draft = reactive({ groups: ['original'] });
  const { editor, readStatus, stop } = editorFor(draft);
  draft.groups.push('submitted');
  const save = editor.save();
  await Promise.resolve();
  expect(vi.getTimerCount()).toBe(1);
  stop();
  await save;
  expect(vi.getTimerCount()).toBe(0);
  expect(readStatus).not.toHaveBeenCalled();
});

it('can check the same save again after a temporary application error', async () => {
  const draft = reactive({ groups: ['original'] });
  const { editor, write, readStatus, stop } = editorFor(draft);
  draft.groups.push('submitted');
  readStatus.mockResolvedValueOnce({
    ...acknowledged,
    status: { ...applied, state: 'error', message: 'Retrying snapshot' },
  });
  const save = editor.save();
  await vi.advanceTimersByTimeAsync(500);
  await save;
  expect(editor.message.value).toBe('Retrying snapshot');
  expect(editor.canRefresh.value).toBe(true);
  await editor.refreshStatus();
  expect(editor.message.value).toBe('applied');
  expect(write).toHaveBeenCalledTimes(1);
  stop();
});

const routingDocument = {
  available: true,
  firewallEnabled: false,
  policy: {
    groups: [{ name: 'Group', clients: [1], defaultExit: 'NL', rules: [] }],
  },
  policyVersion: 'policy-1',
  clients: [{ id: 1, name: 'Peer', enabled: false }],
  status: null,
};

it('loads a routing document created before destination access was added', () => {
  expect(decodeRoutingDocument(routingDocument)).toEqual(routingDocument);
});

it.each([
  { ...routingDocument, policy: { groups: null } },
  { ...routingDocument, clients: [{ id: '1', name: 'Peer', enabled: true }] },
  '<html>Sign in</html>',
])('rejects unusable routing documents at the loader: %j', (body) => {
  expect(() => decodeRoutingDocument(body)).toThrow();
});
