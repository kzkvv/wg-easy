import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { effectScope, reactive } from 'vue';

import { useRoutingEditor } from '../../app/composables/useRoutingEditor';

import type { RoutingStatus, RoutingWrite } from '#shared/routing/editor';

const applied = { revision: 'runtime-1', state: 'applied' } as const;
const acknowledged = { policyVersion: 'policy-2', status: applied };

function editorFor<T extends object>(draft: T) {
  const scope = effectScope();
  const write = vi
    .fn<(body: T, headers: Record<string, string>) => Promise<RoutingWrite>>()
    .mockResolvedValue({
      revision: applied.revision,
      policyVersion: 'policy-2',
    });
  const readStatus = vi
    .fn<
      () => Promise<{ policyVersion: string; status: RoutingStatus | null }>
    >()
    .mockResolvedValue(acknowledged);
  const editor = scope.run(() =>
    useRoutingEditor(
      () => draft,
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

it('keeps the editor usable when the write response has no version', async () => {
  const draft = reactive({ groups: ['original'] });
  const { editor, write, readStatus, stop } = editorFor(draft);
  write.mockResolvedValueOnce({
    revision: applied.revision,
    policyVersion: '',
  });
  draft.groups.push('draft');
  const save = editor.save();
  await vi.runAllTimersAsync();
  await save;
  expect(editor.dirty.value).toBe(true);
  expect(editor.canSave.value).toBe(true);
  expect(editor.message.value).toBe('failed');
  expect(readStatus).not.toHaveBeenCalled();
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
