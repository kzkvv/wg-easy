// The editable document can change independently of the applied runtime rules.
export const routingVersionHeader = 'X-Routing-Policy-Version';

export type RoutingWrite = { revision: string; policyVersion: string };
export type RoutingStatus = {
  revision: string;
  state: 'applied' | 'error';
  message?: string;
};
