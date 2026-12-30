"""Boots the shipped disk image with UEFI and checks it from outside.

Commands run through the QEMU guest agent, as they would on Proxmox.
"""
import base64, glob, json, os, re, socket, ssl, subprocess, sys, tempfile, time, urllib.request

image = sys.argv[1]
work = tempfile.mkdtemp()
disk, agent, serial = (f"{work}/{n}" for n in ("disk.qcow2", "agent", "serial"))
subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", image, "-F", "qcow2", disk, "20G"], check=True)
code = glob.glob("/nix/store/*OVMF*-fd/FV/OVMF_CODE.fd")[0]
vars_ = f"{work}/vars.fd"
with open(code.replace("_CODE", "_VARS"), "rb") as a, open(vars_, "wb") as b:
    b.write(a.read())
vm = subprocess.Popen([
    "qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-smp", "2", "-m", "2048", "-display", "none",
    "-drive", f"if=pflash,format=raw,readonly=on,file={code}", "-drive", f"if=pflash,format=raw,file={vars_}",
    "-device", "virtio-scsi-pci", "-drive", f"if=none,id=d,file={disk}", "-device", "scsi-hd,drive=d",
    "-nic", "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:8443-:443",
    "-serial", f"file:{serial}", "-device", "virtio-serial",
    "-chardev", f"socket,id=a,path={agent},server=on,wait=off", "-device", "virtserialport,chardev=a,name=org.qemu.guest_agent.0"])


def ask(cmd, **args):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(20)
        s.connect(agent)
        s.sendall(json.dumps({"execute": cmd, "arguments": args}).encode() + b"\n")
        return json.loads(s.makefile().readline())["return"]


def run(cmd):
    pid = ask("guest-exec", path="/run/current-system/sw/bin/bash", arg=["-lc", cmd], **{"capture-output": True})["pid"]
    while not (r := ask("guest-exec-status", pid=pid))["exited"]:
        time.sleep(0.2)
    out = "".join(base64.b64decode(r.get(k, "")).decode() for k in ("out-data", "err-data"))
    print(f"$ {cmd}\n{out}", flush=True)
    assert r["exitcode"] == 0, f"exit code {r['exitcode']}"
    return out


tls = ssl.create_default_context()
tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE  # self-signed


def http(path, body=None):
    r = urllib.request.Request("https://127.0.0.1:8443" + path, None if body is None else json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=5, context=tls) as f:
        return f.read().decode()


def wait(what, f, seconds=150):
    end = time.time() + seconds
    while True:
        try:
            if v := f():
                return v
        except Exception as e:
            if time.time() > end:
                raise SystemExit(f"{what}: {e!r}\n" + open(serial, errors="replace").read()[-3000:])
        assert time.time() < end, what
        time.sleep(1)


try:
    start = time.time()
    wait("web interface", lambda: "Phoenix FW" in http("/"))
    print(f"reachable after {time.time() - start:.0f} s")
    text = wait("password on console", lambda: re.search(r"First login: admin / (\S+)", open(serial, errors="replace").read()))
    http("/api/v1/login", {"user": "admin", "password": text[1]})
    print("login with the password from the console works")
    mounts = run("findmnt -rno TARGET,OPTIONS -t btrfs")
    assert "compress" not in mounts
    for m in ("/", "/nix", "/home", "/var", "/var/tmp", "/var/log", "/var/lib/phoenix", "/.snapshots"):
        assert re.search(rf"^{re.escape(m)} ", mounts, re.M), m
    size = lambda: int(run("btrfs filesystem usage -b / | sed -n 's/.*Device size: *//p'"))
    full = size()
    assert full > 18 << 30, "the pool should have grown from 16 to 20 GiB"
    run("btrfs filesystem resize 12G /")
    assert size() == 12 << 30
    run("btrfs filesystem resize max / && btrfs scrub start -B /")
    assert size() == full
    assert run("systemctl --failed --no-legend").strip() == ""
    run("swapon --show --noheadings; free -m; df -h / /boot | cat")
    print("PASS")
finally:
    vm.kill()
