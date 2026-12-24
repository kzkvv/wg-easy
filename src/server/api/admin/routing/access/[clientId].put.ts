import { getHeader, getValidatedRouterParams, readValidatedBody } from 'h3';

import { ClientGetSchema } from '#db/repositories/client/types';
import { definePermissionEventHandler } from '#server/utils/handler';
import { saveDestinationAccess } from '#server/utils/routingPolicy';
import { validateZod } from '#server/utils/types';
import { routingVersionHeader } from '#shared/routing/editor';
import { destinationAccessSchema } from '#shared/routing/policy';

export default definePermissionEventHandler(
  'admin',
  'any',
  async ({ event }) => {
    const { clientId } = await getValidatedRouterParams(
      event,
      validateZod(ClientGetSchema, event)
    );
    const lists = await readValidatedBody(
      event,
      validateZod(destinationAccessSchema, event)
    );
    return saveDestinationAccess(
      clientId,
      lists,
      getHeader(event, routingVersionHeader)
    );
  }
);
