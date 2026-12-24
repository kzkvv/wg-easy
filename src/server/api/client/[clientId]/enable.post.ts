import { createError, getValidatedRouterParams } from 'h3';

import Database from '#server/utils/Database';
import WireGuard from '#server/utils/WireGuard';
import { definePermissionEventHandler } from '#server/utils/handler';
import { assertRoutingPeerSources } from '#server/utils/routingPolicy';
import { validateZod } from '#server/utils/types';
import { ClientGetSchema } from '#db/repositories/client/types';

export default definePermissionEventHandler(
  'clients',
  'update',
  async ({ event, checkPermissions }) => {
    const { clientId } = await getValidatedRouterParams(
      event,
      validateZod(ClientGetSchema, event)
    );

    await WireGuard.saveConfig(async () => {
      const client = await Database.clients.get(clientId);
      checkPermissions(client);

      if (
        client &&
        client.expiresAt !== null &&
        new Date() > new Date(client.expiresAt)
      ) {
        throw createError({
          statusCode: 422,
          statusMessage:
            'Client is expired. Please update the expiration date first.',
          message:
            'Client is expired. Please update the expiration date first.',
        });
      }

      if (client) await assertRoutingPeerSources({ ...client, enabled: true });
      return Database.clients.toggle(clientId, true);
    });
    return { success: true };
  }
);
