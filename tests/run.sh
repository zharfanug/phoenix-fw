#!/bin/sh
# Run every check in a container, whose networks are separate from the host.
set -eu
cd "$(dirname "$0")/.."
docker build -q -t phoenix-fw-test tests >/dev/null
exec docker run --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --security-opt apparmor=unconfined --security-opt seccomp=unconfined \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.netfilter.nf_conntrack_acct=1 \
  -v "$PWD:/src:ro" -w /src -e CARGO_TARGET_DIR=/cache/target -v phoenix-fw-cache:/cache \
  -v phoenix-fw-cargo:/usr/local/cargo/registry phoenix-fw-test sh -ec '
    mkdir -p /run/phoenix-unbound
    cargo fmt --check
    cargo clippy -q --locked --all-targets -- -D warnings
    cargo test -q --locked -- --include-ignored'
