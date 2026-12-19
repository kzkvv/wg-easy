import { computed, onScopeDispose, ref } from 'vue';

import {
  routingVersionHeader,
  type RoutingStatus,
  type RoutingWrite,
} from '#shared/routing/editor';

type MessageKey = 'applying' | 'pending' | 'applied' | 'failed';

export function useRoutingEditor<Draft>(
  readDraft: () => Draft,
  initialVersion: string | undefined,
  write: (
    snapshot: Draft,
    headers: Record<string, string>
  ) => Promise<RoutingWrite>,
  readStatus: (signal: AbortSignal) => Promise<{
    policyVersion: string;
    status: RoutingStatus | null;
  }>,
  translate: (key: MessageKey) => string
) {
  let policyVersion = initialVersion;
  const accepted = ref(JSON.stringify(readDraft()));
  const dirty = computed(() => JSON.stringify(readDraft()) !== accepted.value);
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
    const result = await readStatus(lifetime.signal).catch(() => null);
    const status = result?.status;
    if (
      lifetime.signal.aborted ||
      result?.policyVersion !== policyVersion ||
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
    const snapshot = JSON.stringify(readDraft());
    saving.value = true;
    pendingRevision.value = undefined;
    feedback.value = 'applying';
    try {
      const { revision, policyVersion: nextVersion } = await write(
        JSON.parse(snapshot),
        { [routingVersionHeader]: policyVersion }
      );
      if (lifetime.signal.aborted) return;
      if (
        typeof revision !== 'string' ||
        !revision ||
        typeof nextVersion !== 'string' ||
        !nextVersion
      ) {
        feedback.value = 'failed';
        return;
      }

      policyVersion = nextVersion;
      accepted.value = snapshot;
      pendingRevision.value = revision;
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
