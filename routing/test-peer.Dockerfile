FROM alpine:3.23
RUN apk add --no-cache wireguard-tools iproute2 nftables curl bind-tools
