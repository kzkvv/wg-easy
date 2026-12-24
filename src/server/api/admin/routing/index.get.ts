import { definePermissionEventHandler } from '#server/utils/handler';
import { getRoutingPolicy } from '#server/utils/routingPolicy';

export default definePermissionEventHandler('admin', 'any', getRoutingPolicy);
