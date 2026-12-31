#!/bin/sh
# Run Nix in a container with KVM, for hosts without Nix.
#   nix/run.sh check           boot test networks: gateway, administrators, a pair, VPN and its portal, OSPF, App-ID, web sites, protection, detection, bandwidth limits
#   nix/run.sh image           build result/phoenix-fw.qcow2 (Proxmox)
#   nix/run.sh ova             build result/phoenix-fw.ova (vSphere)
#   nix/run.sh upgrade <key>   build result/phoenix-fw.upgrade, signed with this private key
#   nix/run.sh boot            boot result/phoenix-fw.qcow2, test it and upgrade it
#   nix/run.sh <nix command>   anything else
set -eu
[ "${1:-}" != upgrade ] || key=$(realpath "${2:?the private key is missing}")
cd "$(dirname "$0")/.."
case "${1:-}" in
  check) set -- build --no-link -L --max-jobs 2 path:/src#checks.x86_64-linux.gateway path:/src#checks.x86_64-linux.admins path:/src#checks.x86_64-linux.pair path:/src#checks.x86_64-linux.vpn path:/src#checks.x86_64-linux.ospf path:/src#checks.x86_64-linux.apps path:/src#checks.x86_64-linux.sites path:/src#checks.x86_64-linux.guard path:/src#checks.x86_64-linux.detect path:/src#checks.x86_64-linux.limits ;;
  image | ova) mkdir -p result; set -- build --out-link /tmp/image -L "path:/src#$1"; copy='cp -Lf /tmp/image/* /src/result/' ;;
  upgrade)
    mkdir -p result
    set -- build --out-link /tmp/image -L path:/src#upgrade
    copy='nix shell --inputs-from path:/src nixpkgs#openssl -c sh /src/nix/sign.sh /tmp/image /key.pem /src/result/phoenix-fw.upgrade' ;;
  boot)
    set -- build --out-link /tmp/upgrades -L path:/src#test-upgrades
    copy='nix shell --inputs-from path:/src nixpkgs#qemu_kvm nixpkgs#python3 nixpkgs#OVMF.fd nixpkgs#openssl nixpkgs#xorriso -c sh /src/nix/test-image.sh' ;;
esac
exec docker run --rm --device /dev/kvm ${key:+-v "$key:/key.pem:ro"} -v phoenix-fw-nix:/nix -v "$PWD:/src" -w /src \
  -e OWNER="$(id -u):$(id -g)" -e COPY="${copy:-true}" nixos/nix:latest sh -ec '
    # The build users need it. This changes only the node in the container.
    chmod 666 /dev/kvm
    export NIX_CONFIG="extra-experimental-features = nix-command flakes"
    nix "$@"
    eval "$COPY"
    chown -R "$OWNER" /src/flake.lock /src/result 2>/dev/null || true' sh "$@"
