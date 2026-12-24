import { z } from 'zod';

import type { RoutingPolicy } from './policy';

// The editable document can change independently of the applied runtime rules.
export const routingVersionHeader = 'X-Routing-Policy-Version';

const policyVersion = z.string().min(1);

export const routingWriteSchema = z.object({
  revision: z.string().min(1),
  policyVersion,
});
export type RoutingWrite = z.infer<typeof routingWriteSchema>;

export const routingStatusSchema = z.object({
  revision: z.string(),
  state: z.enum(['applied', 'error']),
  message: z.string().optional(),
});
export type RoutingStatus = z.infer<typeof routingStatusSchema>;

export const routingStatusResponseSchema = z.object({
  policyVersion,
  status: routingStatusSchema.nullable(),
});

// Check the editable shape without importing server-side policy validation.
const exit = z.enum(['NL', 'BY']);
const policyShape = z.object({
  groups: z.array(
    z.object({
      name: z.string(),
      clients: z.array(z.number()),
      defaultExit: exit,
      rules: z.array(
        z.object({
          kind: z.enum(['domain', 'suffix', 'mask', 'regex', 'ip', 'any']),
          value: z.string(),
          exit,
          network: z.enum(['any', 'tcp', 'udp']),
          port: z.number().nullable(),
        })
      ),
    })
  ),
  access: z
    .array(
      z.object({
        clientId: z.number(),
        deny: z.array(z.string()),
        allow: z.array(z.string()),
      })
    )
    .optional(),
}) satisfies z.ZodType<RoutingPolicy>;

const routingDocumentSchema = z.object({
  available: z.boolean(),
  firewallEnabled: z.boolean(),
  policy: policyShape,
  policyVersion,
  clients: z.array(
    z.object({ id: z.number(), name: z.string(), enabled: z.boolean() })
  ),
  status: z.unknown(),
});

export function decodeRoutingDocument(body: unknown) {
  return routingDocumentSchema.parse(body);
}
