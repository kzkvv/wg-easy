import { computed, onScopeDispose, ref } from 'vue';

import {
  routingStatusResponseSchema,
  routingVersionHeader,
  routingWriteSchema,
} from '#shared/routing/editor';

type MessageKey =
  | 'applying'
  | 'pending'
  | 'applied'
  | 'failed'
  | 'invalidStatus'
  | 'invalidWrite';

export function useRoutingEditor<Draft>(
  snapshotDraft: () => Draft,
  initialVersion: string | undefined,
  write: (snapshot: Draft, headers: Record<string, string>) => Promise<unknown>,
  readStatus: (signal: AbortSignal) => Promise<unknown>,
  translate: (key: MessageKey) => string
) {
  let policyVersion = initialVersion;
  const accepted = ref(JSON.stringify(snapshotDraft()));
  const dirty = computed(
    () => JSON.stringify(snapshotDraft()) !== accepted.value
  );
  const saving = ref(false);
  const checking = ref(false);
  const pendingRevision = ref<string>();
  const feedback = ref<MessageKey | { error: string }>();
  const message = computed(() => {
    const result = feedback.value;
    if (!result || (result === 'applied' && dirty.value)) return '';
    return typeof result === 'string' ? translate(result) : result.error;
  });
  const canSave = computed(
    () =>
      Boolean(policyVersion) && dirty.value && !saving.value && !checking.value
  );
  const canRefresh = computed(
    () =>
      pendingRevision.value !== undefined && !saving.value && !checking.value
  );

  const lifetime = new AbortController();
  let endDelay: (() => void) | undefined;
  onScopeDispose(() => {
    lifetime.abort();
    endDelay?.();
  });

  function waitForStatus() {
    return new Promise<void>((resolve) => {
      const timer = setTimeout(() => endDelay?.(), 500);
      endDelay = () => {
        clearTimeout(timer);
        endDelay = undefined;
        resolve();
      };
    });
  }

  async function checkStatus() {
    const revision = pendingRevision.value;
    let body: unknown;
    try {
      body = await readStatus(lifetime.signal);
    } catch {
      return false;
    }
    if (lifetime.signal.aborted) return false;

    const result = routingStatusResponseSchema.safeParse(body);
    if (!result.success) {
      feedback.value = 'invalidStatus';
      return true;
    }
    const { policyVersion: statusVersion, status } = result.data;
    if (
      statusVersion !== policyVersion ||
      !status ||
      status.revision !== revision
    ) {
      return false;
    }

    if (status.state === 'applied') {
      pendingRevision.value = undefined;
      feedback.value = 'applied';
    } else {
      feedback.value = { error: status.message ?? translate('failed') };
    }
    return true;
  }

  async function refreshStatus() {
    if (!canRefresh.value || lifetime.signal.aborted) return;
    checking.value = true;
    try {
      if (!(await checkStatus()) && !lifetime.signal.aborted) {
        feedback.value = 'pending';
      }
    } finally {
      checking.value = false;
    }
  }

  async function save() {
    if (!canSave.value || !policyVersion || lifetime.signal.aborted) return;
    const snapshot = snapshotDraft();
    const snapshotKey = JSON.stringify(snapshot);
    saving.value = true;
    feedback.value = 'applying';
    try {
      const body = await write(snapshot, {
        [routingVersionHeader]: policyVersion,
      });
      if (lifetime.signal.aborted) return;
      const result = routingWriteSchema.safeParse(body);
      if (!result.success) {
        feedback.value = 'invalidWrite';
        return;
      }

      policyVersion = result.data.policyVersion;
      accepted.value = snapshotKey;
      pendingRevision.value = result.data.revision;
      for (let attempt = 0; attempt < 20; attempt++) {
        await waitForStatus();
        if (lifetime.signal.aborted || (await checkStatus())) return;
        if (lifetime.signal.aborted) return;
      }
      feedback.value = 'pending';
    } catch (error) {
      if (!lifetime.signal.aborted) {
        feedback.value =
          error instanceof Error ? { error: error.message } : 'failed';
      }
    } finally {
      saving.value = false;
    }
  }

  return { canSave, canRefresh, checking, dirty, message, refreshStatus, save };
}
