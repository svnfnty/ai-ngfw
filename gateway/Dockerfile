FROM alpine:3.20

RUN apk add --no-cache iproute2 nftables tcpdump curl

COPY nftables/baseline.nft /etc/nftables/baseline.nft
COPY routing/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

