import { getHeader, readValidatedBody } from 'h3';

import { definePermissionEventHandler } from '#server/utils/handler';
import { saveRoutingPolicy } from '#server/utils/routingPolicy';
import { validateZod } from '#server/utils/types';
import { routingVersionHeader } from '#shared/routing/editor';
import { routingPolicySchema } from '#shared/routing/policy';

export default definePermissionEventHandler(
  'admin',
  'any',
  async ({ event }) => {
    return saveRoutingPolicy(
      await readValidatedBody(event, validateZod(routingPolicySchema, event)),
      getHeader(event, routingVersionHeader)
    );
  }
);
