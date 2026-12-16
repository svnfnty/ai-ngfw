FROM alpine:3.20

RUN apk add --no-cache iproute2 nftables tcpdump curl python3

COPY nftables/baseline.nft /etc/nftables/baseline.nft
COPY agent/policy_applier.py /usr/local/bin/policy_applier.py
COPY agent/sync_agent.py /usr/local/bin/sync_agent.py
COPY routing/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/policy_applier.py /usr/local/bin/sync_agent.py

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
