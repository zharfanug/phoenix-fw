# Phoenix FW

A next-generation firewall appliance for virtual machines, on NixOS.

Status: early development, not ready for production.

## What works
- Zones, address and service objects, security rules, NAT, static routes
- DHCP and DNS servers, time synchronisation
- Rules that follow a DHCP client by its MAC, DNS names for DHCP clients
- Edit a candidate, compare, commit. A commit can undo itself unless confirmed
- Every version is kept and can be loaded, downloaded and restored
- Traffic log with search, session count per rule, policy test, packet capture
- Administrators from LDAP (FreeIPA, Active Directory) by group, login codes (TOTP)
- Web interface and REST API, administrators with roles, API tokens, audit log

## Build
Needs Docker and KVM.

    nix/run.sh ova      # result/phoenix-fw.ova for vSphere
    nix/run.sh image    # result/phoenix-fw.qcow2 for Proxmox

## Install
**vSphere:** deploy the OVA. Host name, password, address and SSH key are asked
during deployment.

**Proxmox:** copy the qcow2 to the host, then

    qm create 100 --name phoenix-fw --ostype l26 --machine q35 --bios ovmf \
      --cpu host --cores 2 --memory 2048 --agent 1 --scsihw virtio-scsi-single \
      --efidisk0 local-lvm:0,efitype=4m,pre-enrolled-keys=0 \
      --scsi0 local-lvm:0,import-from=/path/phoenix-fw.qcow2,discard=on \
      --boot order=scsi0 --net0 virtio,bridge=vmbr0

The first adapter is for management and uses DHCP. The console shows the address
and the first password.

## Locked out?
Log in on the console as `admin` and run `sudo phoenixd reset-admin`. It prints a
new password for the web interface and turns the login codes of `admin` off.

## Test
    tests/run.sh        # unit tests, packets through real rules, a real LDAP server
    nix/run.sh check    # virtual networks: a gateway, and directory logins
    nix/run.sh boot     # the disk image: boot, login, resize

## License
[GNU AGPL-3.0](LICENSE)
