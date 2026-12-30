#!/bin/sh
# Tests the disk image in two machines at once: the disk itself, and upgrades
# with a key made for this test, on a machine with a cloud-init drive. Needs the test upgrades in /tmp/upgrades.
set -eu
w=$(mktemp -d)
openssl genpkey -quiet -algorithm ed25519 -out "$w/key.pem"
openssl pkey -in "$w/key.pem" -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n' > "$w/key.pub"
for f in good broken; do
  sh /src/nix/sign.sh /tmp/upgrades/$f "$w/key.pem" "$w/$f"
done
# Settings as Proxmox gives them, which has only a hash of the password.
mkdir "$w/cidata"
cat > "$w/cidata/user-data" <<END
#cloud-config
hostname: fw7
manage_etc_hosts: true
user: admin
password: $(openssl passwd -5 "password for the test")
chpasswd:
  expire: False
users:
  - default
END
cat > "$w/cidata/network-config" <<END
version: 1
config:
    - type: physical
      name: eth0
      mac_address: '52:54:00:12:34:56'
      subnets:
      - type: static
        address: '10.0.2.15'
        netmask: '255.255.255.0'
        gateway: '10.0.2.2'
END
xorriso -as mkisofs -quiet -V cidata -J -r -o "$w/cidata.iso" "$w/cidata"
python3 -I /src/nix/test-image.py /src/result/phoenix-fw.qcow2 disk > "$w/disk.log" 2>&1 &
disk=$!
python3 -I /src/nix/test-image.py /src/result/phoenix-fw.qcow2 upgrade "$w" > "$w/upgrade.log" 2>&1 &
upgrade=$!
failed=0
wait $disk || failed=1
wait $upgrade || failed=1
cat "$w/disk.log" "$w/upgrade.log"
exit $failed
