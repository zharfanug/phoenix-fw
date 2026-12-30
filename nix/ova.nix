# The disk image as an OVA for vSphere.
{ runCommand, qemu-utils, python3, image }:
runCommand "phoenix-fw-ova" { nativeBuildInputs = [ qemu-utils python3 ]; } ''
  mkdir $out
  qemu-img convert -O vmdk -o subformat=streamOptimized,adapter_type=lsilogic ${image}/phoenix-fw.qcow2 phoenix-fw-disk1.vmdk
  python3 -I ${./ova.py} ${toString image.sizeGiB} $out/phoenix-fw.ova
''
