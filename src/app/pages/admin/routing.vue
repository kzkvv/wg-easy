<template>
  <main v-if="data" class="space-y-4">
    <p v-if="!data.available">{{ t('routing.unavailable') }}</p>
    <form
      v-else
      ref="routingForm"
      class="space-y-4"
      @invalid.capture="openInvalidGroup"
      @submit.prevent="save"
    >
      <p v-if="data.firewallEnabled">{{ t('routing.firewallEnabled') }}</p>
      <p v-if="statusMessage" role="status">{{ statusMessage }}</p>
      <p v-if="dirty" role="status">{{ t('routing.unsaved') }}</p>
      <div v-if="policy.groups.length" class="flex justify-end gap-2">
        <BaseSecondaryButton
          type="button"
          class="rounded-lg !px-2"
          :aria-label="t('routing.collapseAll')"
          :title="t('routing.collapseAll')"
          @click="setGroupsOpen(false)"
        >
          <ChevronDoubleUpIcon class="h-4 w-4" aria-hidden="true" />
        </BaseSecondaryButton>
        <BaseSecondaryButton
          type="button"
          class="rounded-lg !px-2"
          :aria-label="t('routing.expandAll')"
          :title="t('routing.expandAll')"
          @click="setGroupsOpen(true)"
        >
          <ChevronDoubleDownIcon class="h-4 w-4" aria-hidden="true" />
        </BaseSecondaryButton>
      </div>
      <details
        v-for="(group, index) in policy.groups"
        :key="itemKey(group)"
        open
        class="group rounded-lg border-2 border-gray-100 dark:border-neutral-700"
      >
        <summary
          class="flex cursor-pointer list-none items-center justify-between gap-2 rounded-lg px-4 py-3 font-medium text-gray-700 hover:bg-gray-50 focus-visible:outline-red-800 dark:text-neutral-200 dark:hover:bg-neutral-700 [&::-webkit-details-marker]:hidden"
        >
          <span class="min-w-0 break-words">{{
            group.name || t('routing.group') + ' ' + (index + 1)
          }}</span>
          <ChevronDownIcon
            class="h-5 w-5 shrink-0 transition-transform group-open:rotate-180"
            aria-hidden="true"
          />
        </summary>
        <div
          class="space-y-3 border-t-2 border-gray-100 p-3 dark:border-neutral-700"
        >
          <div class="grid gap-2 sm:grid-cols-2">
            <label>
              {{ t('routing.name') }}
              <input
                v-model.trim="group.name"
                required
                maxlength="80"
                class="routing-input"
              />
            </label>
            <label>
              {{ t('routing.defaultExit') }}
              <select v-model="group.defaultExit" class="routing-input">
                <option value="NL">NL</option>
                <option value="BY">BY</option>
              </select>
            </label>
          </div>
          <label class="block">
            {{ t('routing.clients') }}
            <select v-model="group.clients" multiple class="routing-input">
              <option
                v-for="peer in data.clients"
                :key="peer.id"
                :value="peer.id"
                :disabled="
                  policy.groups.some(
                    (other) =>
                      other !== group && other.clients.includes(peer.id)
                  )
                "
              >
                {{ peer.name
                }}{{ peer.enabled ? '' : ' (' + t('routing.disabled') + ')' }}
              </option>
            </select>
          </label>
          <p v-if="group.rules.length > 1" class="text-sm">
            {{ t('routing.order') }}
          </p>
          <ol
            class="space-y-2"
            :class="{ 'py-1.5': group.rules.length }"
            @dragover="dragOver($event, group)"
            @dragleave="dragLeave"
            @drop="drop($event, group)"
          >
            <li
              v-for="(rule, ruleIndex) in group.rules"
              :key="itemKey(rule)"
              class="relative flex items-start gap-2 rounded-lg border-2 border-gray-100 p-2 before:pointer-events-none before:absolute before:inset-x-2 before:z-10 before:h-0.5 before:rounded-full before:bg-red-700 before:content-[''] dark:border-neutral-700 dark:before:bg-red-400"
              :class="
                dropTarget?.rule === rule
                  ? dropTarget.after
                    ? 'before:-bottom-1.5'
                    : 'before:-top-1.5'
                  : 'before:hidden'
              "
            >
              <BaseSecondaryButton
                type="button"
                class="mt-5 shrink-0 cursor-grab rounded-lg active:cursor-grabbing"
                draggable="true"
                aria-keyshortcuts="ArrowUp ArrowDown"
                :aria-label="t('routing.dragRule', { position: ruleIndex + 1 })"
                :title="t('routing.dragRule', { position: ruleIndex + 1 })"
                @dragstart="startDrag($event, group, rule)"
                @dragend="endDrag"
                @keydown.up.prevent="
                  move(group, ruleIndex, ruleIndex - 1, $event)
                "
                @keydown.down.prevent="
                  move(group, ruleIndex, ruleIndex + 1, $event)
                "
              >
                <Bars3Icon class="h-4 w-4" aria-hidden="true" />
              </BaseSecondaryButton>
              <div
                class="grid min-w-0 flex-1 gap-2 sm:grid-cols-2 xl:grid-cols-5"
              >
                <label class="min-w-0">
                  {{ t('routing.match') }}
                  <select
                    v-model="rule.kind"
                    class="routing-input"
                    @change="clearAny(rule)"
                  >
                    <option v-for="kind in kinds" :key="kind" :value="kind">
                      {{ t('routing.kinds.' + kind) }}
                    </option>
                  </select>
                </label>
                <label class="min-w-0">
                  {{ t('routing.value') }}
                  <input
                    v-model.trim="rule.value"
                    maxlength="253"
                    :disabled="rule.kind === 'any'"
                    class="routing-input"
                  />
                </label>
                <label class="min-w-0">
                  {{ t('routing.protocol') }}
                  <select v-model="rule.network" class="routing-input">
                    <option value="any">{{ t('routing.kinds.any') }}</option>
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                  </select>
                </label>
                <label class="min-w-0">
                  {{ t('routing.port') }}
                  <input
                    :value="rule.port ?? ''"
                    type="number"
                    min="1"
                    max="65535"
                    class="routing-input"
                    @input="setPort(rule, $event)"
                  />
                </label>
                <label class="min-w-0">
                  {{ t('routing.exit') }}
                  <select v-model="rule.exit" class="routing-input">
                    <option value="NL">NL</option>
                    <option value="BY">BY</option>
                  </select>
                </label>
              </div>
              <BaseSecondaryButton
                type="button"
                class="mt-5 shrink-0 rounded-lg"
                :aria-label="t('routing.removeRule')"
                :title="t('routing.removeRule')"
                @click="group.rules.splice(ruleIndex, 1)"
              >
                <IconsDelete class="h-4 w-4" aria-hidden="true" />
              </BaseSecondaryButton>
            </li>
          </ol>
          <div class="flex flex-wrap justify-between gap-2">
            <BaseSecondaryButton
              type="button"
              class="gap-2 rounded-lg"
              @click="addRule(group)"
            >
              <IconsPlus class="h-4 w-4" aria-hidden="true" />
              {{ t('routing.addRule') }}
            </BaseSecondaryButton>
            <BaseSecondaryButton
              type="button"
              class="gap-2 rounded-lg"
              @click="policy.groups.splice(index, 1)"
            >
              <IconsDelete class="h-4 w-4" aria-hidden="true" />
              {{ t('routing.removeGroup') }}
            </BaseSecondaryButton>
          </div>
        </div>
      </details>
      <div class="flex flex-wrap gap-2">
        <FormPrimaryActionField
          type="submit"
          :disabled="!canSave"
          :label="t('form.save')"
        />
        <BaseSecondaryButton
          type="button"
          class="gap-2 rounded-lg"
          @click="addGroup"
        >
          <IconsPlus class="h-4 w-4" aria-hidden="true" />
          {{ t('routing.addGroup') }}
        </BaseSecondaryButton>
        <BaseSecondaryButton
          v-if="canRefresh || checking"
          type="button"
          class="gap-2 rounded-lg"
          :disabled="checking"
          @click="refreshStatus"
        >
          {{ t('routing.refreshStatus') }}
        </BaseSecondaryButton>
      </div>
    </form>
  </main>
  <p v-else-if="error" role="alert">{{ t('routing.loadFailed') }}</p>
</template>

<script setup lang="ts">
import {
  Bars3Icon,
  ChevronDoubleDownIcon,
  ChevronDoubleUpIcon,
  ChevronDownIcon,
} from '@heroicons/vue/24/outline';

import { $fetch } from '#imports';
import {
  decodeRoutingDocument,
  routingStatusSchema,
} from '#shared/routing/editor';
import type { RoutingGroup, RoutingRule } from '#shared/routing/policy';

const { t } = useI18n();
const { data, error } = await useFetch('/api/admin/routing', {
  transform: decodeRoutingDocument,
});
const routingForm = useTemplateRef<HTMLFormElement>('routingForm');
const policy = ref({ groups: copyGroups(data.value?.policy.groups ?? []) });
const kinds = ['domain', 'suffix', 'mask', 'regex', 'ip', 'any'] as const;
const { canSave, canRefresh, checking, dirty, message, refreshStatus, save } =
  useRoutingEditor(
    () => ({ groups: copyGroups(policy.value.groups) }),
    data.value?.policyVersion,
    (body, headers) =>
      $fetch('/api/admin/routing', { method: 'PUT', body, headers, retry: 0 }),
    (signal) => $fetch('/api/admin/routing', { signal, retry: 0 }),
    (key) => t('routing.' + key)
  );
const statusMessage = computed(() => {
  if (message.value || dirty.value) return message.value;
  const result = routingStatusSchema.nullable().safeParse(data.value?.status);
  if (!result.success) return t('routing.invalidStatus');
  const status = result.data;
  return status?.state === 'error'
    ? (status.message ?? t('routing.failed'))
    : '';
});
const keys = new WeakMap<RoutingGroup | RoutingRule, number>();
let nextKey = 0;
const drag = shallowRef<{ group: RoutingGroup; rule: RoutingRule } | null>(
  null
);
const dropTarget = shallowRef<{ rule: RoutingRule; after: boolean } | null>(
  null
);

function copyGroups(groups: RoutingGroup[]): RoutingGroup[] {
  return groups.map((group) => ({
    ...group,
    clients: [...group.clients],
    rules: group.rules.map((rule) => ({ ...rule })),
  }));
}

function itemKey(item: RoutingGroup | RoutingRule) {
  let key = keys.get(item);
  if (key === undefined) {
    key = nextKey++;
    keys.set(item, key);
  }
  return key;
}

function openInvalidGroup(event: Event) {
  const group = (event.target as HTMLElement).closest('details');
  if (group) group.open = true;
}

function setGroupsOpen(open: boolean) {
  routingForm.value
    ?.querySelectorAll<HTMLDetailsElement>(':scope > details')
    .forEach((group) => {
      group.open = open;
    });
}

function addGroup() {
  policy.value.groups.push({
    name: '',
    clients: [],
    defaultExit: 'NL',
    rules: [],
  });
}

function addRule(group: RoutingGroup) {
  group.rules.push({
    kind: 'suffix',
    value: '',
    exit: 'BY',
    network: 'any',
    port: null,
  });
}

function clearAny(rule: RoutingRule) {
  if (rule.kind === 'any') rule.value = '';
}

function setPort(rule: RoutingRule, event: Event) {
  const input = event.target as HTMLInputElement;
  rule.port = input.value ? input.valueAsNumber : null;
}

function move(
  group: RoutingGroup,
  from: number,
  to: number,
  event?: KeyboardEvent
) {
  if (from < 0 || to < 0 || to >= group.rules.length || from === to) return;
  const [rule] = group.rules.splice(from, 1);
  if (!rule) return;
  group.rules.splice(to, 0, rule);

  const handle = event?.currentTarget;
  if (handle instanceof HTMLElement) void nextTick(() => handle.focus());
}

function startDrag(event: DragEvent, group: RoutingGroup, rule: RoutingRule) {
  if (!event.dataTransfer) return;
  event.dataTransfer.effectAllowed = 'move';
  event.dataTransfer.setData('text/plain', String(itemKey(rule)));
  drag.value = { group, rule };
}

function endDrag() {
  drag.value = null;
  dropTarget.value = null;
}

function insertionIndex(event: DragEvent) {
  const rows = Array.from((event.currentTarget as HTMLOListElement).children);
  const index = rows.findIndex((row) => {
    const { top, height } = row.getBoundingClientRect();
    return event.clientY < top + height / 2;
  });
  return index < 0 ? rows.length : index;
}

function dragOver(event: DragEvent, group: RoutingGroup) {
  const origin = drag.value;
  if (origin?.group !== group) return;
  event.preventDefault();
  if (event.dataTransfer) event.dataTransfer.dropEffect = 'move';

  const from = group.rules.indexOf(origin.rule);
  const index = insertionIndex(event);
  if (index === from || index === from + 1) {
    dropTarget.value = null;
    return;
  }
  const rule = group.rules[index] ?? group.rules.at(-1);
  dropTarget.value = rule
    ? { rule, after: index === group.rules.length }
    : null;
}

function dragLeave(event: DragEvent) {
  const list = event.currentTarget as HTMLOListElement;
  const next = event.relatedTarget;
  if (!(next instanceof Node && list.contains(next))) {
    dropTarget.value = null;
  }
}

function drop(event: DragEvent, group: RoutingGroup) {
  const origin = drag.value;
  if (origin?.group !== group) return;
  event.preventDefault();
  endDrag();

  const from = group.rules.indexOf(origin.rule);
  const index = insertionIndex(event);
  move(group, from, index - Number(from < index));
}
</script>

<style scoped>
.routing-input {
  @apply block w-full rounded border border-neutral-400 bg-white px-2 py-1 text-black dark:bg-neutral-800 dark:text-white;
}
</style>
