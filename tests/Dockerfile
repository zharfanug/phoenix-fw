FROM rust:1-trixie
RUN rustup component add clippy rustfmt \
 && apt-get update && apt-get install -y --no-install-recommends \
      conntrack curl dns-root-data iproute2 iputils-ping kea-dhcp4-server keepalived ldap-utils nftables slapd socat unbound wireguard-tools \
 && cp /usr/share/dns/root.key /var/lib/unbound/root.key \
 && rm -rf /var/lib/apt/lists/*
