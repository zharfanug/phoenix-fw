#!/bin/sh
# Run Nix in a container with KVM, for hosts without Nix.
#   nix/run.sh check           boot test networks: gateway, and administrators
#   nix/run.sh image           build result/phoenix-fw.qcow2 (Proxmox)
#   nix/run.sh ova             build result/phoenix-fw.ova (vSphere)
#   nix/run.sh boot            boot result/phoenix-fw.qcow2 and test it
#   nix/run.sh <nix command>   anything else
set -eu
cd "$(dirname "$0")/.."
case "${1:-}" in
  check) set -- build --no-link -L --max-jobs 2 path:/src#checks.x86_64-linux.gateway path:/src#checks.x86_64-linux.admins ;;
  image | ova) mkdir -p result; set -- build --out-link /tmp/image -L "path:/src#$1"; copy='cp -Lf /tmp/image/* /src/result/' ;;
  boot)
    set -- shell --inputs-from path:/src nixpkgs#qemu_kvm nixpkgs#python3 nixpkgs#OVMF.fd -c \
      python3 -I /src/nix/test-image.py /src/result/phoenix-fw.qcow2 ;;
esac
exec docker run --rm --device /dev/kvm -v phoenix-fw-nix:/nix -v "$PWD:/src" -w /src \
  -e OWNER="$(id -u):$(id -g)" -e COPY="${copy:-true}" nixos/nix:latest sh -ec '
    # The build users need it. This changes only the node in the container.
    chmod 666 /dev/kvm
    nix --extra-experimental-features "nix-command flakes" "$@"
    eval "$COPY"
    chown -R "$OWNER" /src/flake.lock /src/result 2>/dev/null || true' sh "$@"
