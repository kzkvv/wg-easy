FROM ghcr.io/sagernet/sing-box:v1.14.6 AS sing-box
FROM docker.io/library/node:krypton-alpine@sha256:06d7adf3e0ef61a13f1d28682726366f97a15aa1888c934d3ecec86c33918b53
WORKDIR /router
RUN apk add --no-cache iproute2 nftables
RUN npm install --ignore-scripts --omit=dev --no-package-lock --no-save zod@4.6.7
COPY --from=sing-box /usr/local/bin/sing-box /usr/local/bin/sing-box
COPY src/server/utils/interfaceName.ts src/shared/routing/policy.ts routing/render.ts routing/run.ts ./
CMD ["node", "run.ts"]
