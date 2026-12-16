<template>
  <Panel v-if="data?.available">
    <PanelHead>
      <PanelHeadTitle>{{ t('routing.access.title') }}</PanelHeadTitle>
    </PanelHead>
    <PanelBody>
      <p v-if="data.firewallEnabled">
        {{ t('routing.access.legacyFirewall') }}
      </p>
      <FormElement v-else @submit.prevent="save">
        <FormGroup>
          <FormHeading :description="t('routing.access.description')">
            {{ t('routing.access.deny') }}
          </FormHeading>
          <FormArrayField v-model="deny" name="deny" />
        </FormGroup>
        <FormGroup>
          <FormHeading :description="t('routing.access.allowDescription')">
            {{ t('routing.access.allow') }}
          </FormHeading>
          <FormArrayField v-model="allow" name="allow" />
        </FormGroup>
        <FormGroup>
          <p v-if="message" role="status">{{ message }}</p>
          <FormPrimaryActionField
            type="submit"
            :label="t('form.save')"
            :disabled="saving"
          />
        </FormGroup>
      </FormElement>
    </PanelBody>
  </Panel>
</template>

<script lang="ts" setup>
import { $fetch } from '#imports';

const props = defineProps<{ clientId: number }>();
const { t } = useI18n();
const { data, refresh } = await useFetch('/api/admin/routing', {
  key: 'destination-access-' + props.clientId,
});
const current = computed(() =>
  data.value?.policy.access?.find((entry) => entry.clientId === props.clientId)
);
const deny = ref<string[]>([]);
const allow = ref<string[]>([]);
const saving = ref(false);
const message = ref('');

watch(
  current,
  (lists) => {
    deny.value = [...(lists?.deny ?? [])];
    allow.value = [...(lists?.allow ?? [])];
  },
  { immediate: true }
);

async function save() {
  saving.value = true;
  message.value = t('routing.applying');
  try {
    const { revision } = await $fetch(
      `/api/admin/routing/access/${props.clientId}`,
      {
        method: 'PUT',
        body: { deny: deny.value, allow: allow.value },
      }
    );
    for (let attempt = 0; attempt < 20; attempt++) {
      const { status } = await $fetch('/api/admin/routing');
      if (status?.revision === revision) {
        await refresh();
        message.value =
          status.state === 'applied'
            ? t('routing.applied')
            : (status.message ?? t('routing.failed'));
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 500));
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
