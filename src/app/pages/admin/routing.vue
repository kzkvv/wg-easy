<template>
  <main v-if="data" class="space-y-4">
    <p v-if="!data.available">{{ t('routing.unavailable') }}</p>
    <form v-else class="space-y-4" @submit.prevent="save">
      <p v-if="data.firewallEnabled">{{ t('routing.firewallEnabled') }}</p>
      <p v-if="statusMessage" role="status">{{ statusMessage }}</p>
      <fieldset
        v-for="(group, index) in policy.groups"
        :key="index"
        class="space-y-3 rounded border border-neutral-400 p-3"
      >
        <legend class="font-medium">
          {{ t('routing.group') }} {{ index + 1 }}
        </legend>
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
                  (other) => other !== group && other.clients.includes(peer.id)
                )
              "
            >
              {{ peer.name
              }}{{ peer.enabled ? '' : ' (' + t('routing.disabled') + ')' }}
            </option>
          </select>
        </label>
        <p class="text-sm">{{ t('routing.order') }}</p>
        <ol class="space-y-2">
          <li
            v-for="(rule, ruleIndex) in group.rules"
            :key="ruleIndex"
            class="space-y-1 rounded border border-neutral-400 p-2"
            draggable="true"
            @dragstart="startDrag($event, index, ruleIndex)"
            @dragend="drag = null"
            @dragover.prevent
            @drop.prevent="drop(index, ruleIndex)"
          >
            <div class="grid gap-1 sm:grid-cols-2 xl:grid-cols-5">
              <label>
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
              <label>
                {{ t('routing.value') }}
                <input
                  v-model.trim="rule.value"
                  maxlength="253"
                  :disabled="rule.kind === 'any'"
                  class="routing-input"
                />
              </label>
              <label>
                {{ t('routing.protocol') }}
                <select v-model="rule.network" class="routing-input">
                  <option value="any">{{ t('routing.kinds.any') }}</option>
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                </select>
              </label>
              <label>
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
              <label>
                {{ t('routing.exit') }}
                <select v-model="rule.exit" class="routing-input">
                  <option value="NL">NL</option>
                  <option value="BY">BY</option>
                </select>
              </label>
            </div>
            <div class="flex flex-wrap gap-2">
              <button
                type="button"
                class="routing-button"
                :disabled="ruleIndex === 0"
                @click="move(group, ruleIndex, ruleIndex - 1)"
              >
                {{ t('routing.up') }}
              </button>
              <button
                type="button"
                class="routing-button"
                :disabled="ruleIndex === group.rules.length - 1"
                @click="move(group, ruleIndex, ruleIndex + 1)"
              >
                {{ t('routing.down') }}
              </button>
              <button
                type="button"
                class="routing-button"
                @click="group.rules.splice(ruleIndex, 1)"
              >
                {{ t('routing.removeRule') }}
              </button>
            </div>
          </li>
        </ol>
        <div class="flex flex-wrap gap-2">
          <button type="button" class="routing-button" @click="addRule(group)">
            {{ t('routing.addRule') }}
          </button>
          <button
            type="button"
            class="routing-button"
            @click="policy.groups.splice(index, 1)"
          >
            {{ t('routing.removeGroup') }}
          </button>
        </div>
      </fieldset>
      <div class="flex flex-wrap gap-2">
        <button type="button" class="routing-button" @click="addGroup">
          {{ t('routing.addGroup') }}
        </button>
        <FormPrimaryActionField
          type="submit"
          :disabled="saving"
          :label="t('form.save')"
        />
      </div>
    </form>
  </main>
</template>

<script setup lang="ts">
import { $fetch } from '#imports';
import type {
  RoutingGroup,
  RoutingPolicy,
  RoutingRule,
} from '#shared/routing/policy';

const { t } = useI18n();
const { data, refresh } = await useFetch('/api/admin/routing');
const policy = ref<RoutingPolicy>(
  JSON.parse(JSON.stringify(data.value?.policy ?? { groups: [] }))
);
const kinds = ['domain', 'suffix', 'mask', 'regex', 'ip', 'any'] as const;
const saving = ref(false);
const message = ref('');
const statusMessage = computed(() => {
  const status = data.value?.status;
  return (
    message.value ||
    (status?.state === 'error' ? (status.message ?? t('routing.failed')) : '')
  );
});
const drag = ref<{ group: number; rule: number } | null>(null);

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

function move(group: RoutingGroup, from: number, to: number) {
  if (to < 0 || to >= group.rules.length || from === to) return;
  const [rule] = group.rules.splice(from, 1);
  if (rule) group.rules.splice(to, 0, rule);
}

function startDrag(event: DragEvent, group: number, rule: number) {
  if (event.target !== event.currentTarget) {
    event.preventDefault();
    return;
  }
  drag.value = { group, rule };
  event.dataTransfer?.setData('text/plain', String(rule));
}

function drop(group: number, rule: number) {
  const origin = drag.value;
  drag.value = null;
  if (origin?.group === group && policy.value.groups[group]) {
    move(policy.value.groups[group], origin.rule, rule);
  }
}

async function save() {
  saving.value = true;
  message.value = t('routing.applying');
  try {
    const { revision } = await $fetch('/api/admin/routing', {
      method: 'PUT',
      body: policy.value,
    });
    for (let attempt = 0; attempt < 20; attempt++) {
      await new Promise((resolve) => setTimeout(resolve, 500));
      await refresh();
      const status = data.value?.status;
      if (status?.revision === revision) {
        message.value =
          status.state === 'applied'
            ? t('routing.applied')
            : (status.message ?? t('routing.failed'));
        return;
      }
    }
    message.value = t('routing.pending');
  } catch (error) {
    message.value =
      error instanceof Error ? error.message : t('routing.failed');
  } finally {
    saving.value = false;
  }
}
</script>

<style scoped>
.routing-input {
  @apply block w-full rounded border border-neutral-400 bg-white px-2 py-1 text-black dark:bg-neutral-800 dark:text-white;
}
.routing-button {
  @apply rounded border border-neutral-400 px-2 py-1 disabled:opacity-50;
}
</style>
