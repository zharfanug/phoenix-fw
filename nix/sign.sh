#!/bin/sh
# Signs an upgrade: sign.sh <built directory> <private key> <file to write>
set -eu
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
{ echo "phoenix-upgrade 1"; cat "$1/manifest"; } > "$t/head"
openssl pkeyutl -sign -rawin -inkey "$2" -in "$t/head" -out "$t/signature"
{ cat "$t/head"; od -An -v -tx1 "$t/signature" | tr -d ' \n'; echo; cat "$1/system"; } > "$3"
