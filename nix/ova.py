"""Wraps phoenix-fw-disk1.vmdk in the current directory into an OVA.

    ova.py <disk size in GiB> <output>
"""
import hashlib, os, sys, tarfile

NAME, DISK, GIB = "phoenix-fw", "phoenix-fw-disk1.vmdk", int(sys.argv[1])
NETS = ["Management", "Untrust", "Trust"]
PROPS = [
    ("hostname", "string", "phoenix", "Host name", "Without domain."),
    ("admin_password", "password", "", "Admin password", "At least 12 characters. If empty, a random one is shown on the console."),
    ("mgmt_address", "string", "", "Management address", "For example 192.0.2.10/24. Empty uses DHCP."),
    ("mgmt_gateway", "string", "", "Management gateway", "Only with a fixed address."),
    ("ssh_key", "string", "", "SSH public key", "For the account admin. SSH accepts keys only."),
]

def item(**kw):
    order = ["Address", "AddressOnParent", "AllocationUnits", "AutomaticAllocation", "Connection", "ElementName",
             "HostResource", "InstanceID", "Parent", "ResourceSubType", "ResourceType", "VirtualQuantity"]
    return "<Item>" + "".join(f"<rasd:{k}>{kw[k]}</rasd:{k}>" for k in order if k in kw) + "</Item>\n"

hw = item(ElementName="2 vCPU", InstanceID=1, ResourceType=3, VirtualQuantity=2, AllocationUnits="hertz * 10^6")
hw += item(ElementName="2048 MB memory", InstanceID=2, ResourceType=4, VirtualQuantity=2048, AllocationUnits="byte * 2^20")
hw += item(ElementName="SCSI controller 0", InstanceID=3, ResourceType=6, ResourceSubType="VirtualSCSI", Address=0)
hw += item(ElementName="Hard disk 1", InstanceID=4, ResourceType=17, HostResource="ovf:/disk/disk1", Parent=3, AddressOnParent=0)
for n, net in enumerate(NETS):
    hw += item(ElementName=f"Network adapter {n+1}", InstanceID=5 + n, ResourceType=10, ResourceSubType="VmxNet3",
               Connection=net, AutomaticAllocation="true", AddressOnParent=7 + n)
props = "".join(
    f'<Property ovf:key="{k}" ovf:type="string"{" ovf:password=\"true\"" if t == "password" else ""} ovf:userConfigurable="true" ovf:value="{v}">'
    f"<Label>{l}</Label><Description>{d}</Description></Property>\n" for k, t, v, l, d in PROPS)
ovf = f"""<?xml version="1.0" encoding="UTF-8"?>
<Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/1" xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1" xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData" xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData" xmlns:vmw="http://www.vmware.com/schema/ovf">
<References><File ovf:href="{DISK}" ovf:id="file1" ovf:size="{os.path.getsize(DISK)}"/></References>
<DiskSection><Info>Disks</Info><Disk ovf:capacity="{GIB}" ovf:capacityAllocationUnits="byte * 2^30" ovf:diskId="disk1" ovf:fileRef="file1" ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"/></DiskSection>
<NetworkSection><Info>Networks</Info>{"".join(f'<Network ovf:name="{n}"><Description>{n}</Description></Network>' for n in NETS)}</NetworkSection>
<VirtualSystem ovf:id="{NAME}"><Info>Phoenix FW</Info><Name>{NAME}</Name>
<OperatingSystemSection ovf:id="101" vmw:osType="other6xLinux64Guest"><Info>Guest</Info></OperatingSystemSection>
<VirtualHardwareSection ovf:transport="com.vmware.guestInfo"><Info>Hardware</Info>
<System><vssd:ElementName>Virtual Hardware Family</vssd:ElementName><vssd:InstanceID>0</vssd:InstanceID><vssd:VirtualSystemType>vmx-19</vssd:VirtualSystemType></System>
{hw}<vmw:Config ovf:required="false" vmw:key="firmware" vmw:value="efi"/>
</VirtualHardwareSection>
<ProductSection><Info>Settings</Info><Product>Phoenix FW</Product>
{props}</ProductSection>
</VirtualSystem></Envelope>
"""
with open(f"{NAME}.ovf", "w") as f:
    f.write(ovf)
with open(f"{NAME}.mf", "w") as mf:
    for n in (f"{NAME}.ovf", DISK):
        with open(n, "rb") as f:
            mf.write(f"SHA256({n})= {hashlib.file_digest(f, 'sha256').hexdigest()}\n")
with tarfile.open(sys.argv[2], "w", format=tarfile.USTAR_FORMAT) as t:
    for n in (f"{NAME}.ovf", f"{NAME}.mf", DISK):
        i = t.gettarinfo(n)
        i.mtime, i.mode, i.uid, i.gid, i.uname, i.gname = 0, 0o644, 0, 0, "", ""
        with open(n, "rb") as f:
            t.addfile(i, f)
