FROM rust:1-trixie
RUN rustup component add clippy rustfmt \
 && apt-get update && apt-get install -y --no-install-recommends \
      conntrack dns-root-data iproute2 iputils-ping kea-dhcp4-server nftables socat unbound \
 && cp /usr/share/dns/root.key /var/lib/unbound/root.key \
 && rm -rf /var/lib/apt/lists/*
