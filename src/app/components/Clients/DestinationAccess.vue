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
          <p v-if="dirty" role="status">{{ t('routing.unsaved') }}</p>
          <FormPrimaryActionField
            type="submit"
            :label="t('form.save')"
            :disabled="!canSave"
          />
          <BaseSecondaryButton
            v-if="canRefresh || checking"
            type="button"
            :disabled="checking"
            @click="refreshStatus"
          >
            {{ t('routing.refreshStatus') }}
          </BaseSecondaryButton>
        </FormGroup>
      </FormElement>
    </PanelBody>
  </Panel>
  <p v-else-if="error" role="alert">{{ t('routing.loadFailed') }}</p>
</template>

<script lang="ts" setup>
import { $fetch } from '#imports';
import { decodeRoutingDocument } from '#shared/routing/editor';

const props = defineProps<{ clientId: number }>();
const { t } = useI18n();
const clientId = props.clientId;
const { data, error } = await useFetch('/api/admin/routing', {
  key: 'destination-access-' + clientId,
  transform: decodeRoutingDocument,
});
const current = data.value?.policy.access?.find(
  (entry) => entry.clientId === clientId
);
const deny = ref([...(current?.deny ?? [])]);
const allow = ref([...(current?.allow ?? [])]);
const { canSave, canRefresh, checking, dirty, message, refreshStatus, save } =
  useRoutingEditor(
    () => ({ deny: [...deny.value], allow: [...allow.value] }),
    data.value?.policyVersion,
    (body, headers) =>
      $fetch(`/api/admin/routing/access/${clientId}`, {
        method: 'PUT',
        body,
        headers,
        retry: 0,
      }),
    (signal) => $fetch('/api/admin/routing', { signal, retry: 0 }),
    (key) => t('routing.' + key)
  );
</script>
