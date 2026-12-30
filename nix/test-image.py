"""Boots the shipped disk image with UEFI and checks it from outside.

    test-image.py <image> disk
    test-image.py <image> upgrade <directory with key.pub, cidata.iso and signed files>

Commands run through the QEMU guest agent, as they would on Proxmox.
"""
import base64, glob, json, os, re, socket, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

image, mode = sys.argv[1:3]
port = {"disk": 8443, "upgrade": 8444}[mode]
work = tempfile.mkdtemp()
disk, agent, serial = (f"{work}/{n}" for n in ("disk.qcow2", "agent", "serial"))
subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", image, "-F", "qcow2", disk, "20G"], check=True)
code = glob.glob("/nix/store/*OVMF*-fd/FV/OVMF_CODE.fd")[0]
vars_ = f"{work}/vars.fd"
with open(code.replace("_CODE", "_VARS"), "rb") as a, open(vars_, "wb") as b:
    b.write(a.read())
drive = ["-drive", f"if=none,id=c,readonly=on,format=raw,file={sys.argv[3]}/cidata.iso", "-device", "scsi-cd,drive=c"] if mode == "upgrade" else []
vm = subprocess.Popen([
    "qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-smp", "2", "-m", "2048", "-display", "none",
    "-drive", f"if=pflash,format=raw,readonly=on,file={code}", "-drive", f"if=pflash,format=raw,file={vars_}",
    "-device", "virtio-scsi-pci", "-drive", f"if=none,id=d,file={disk}", "-device", "scsi-hd,drive=d",
    "-nic", f"user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:{port}-:443",
    "-serial", f"file:{serial}", "-device", "virtio-serial",
    "-chardev", f"socket,id=a,path={agent},server=on,wait=off", "-device", "virtserialport,chardev=a,name=org.qemu.guest_agent.0", *drive])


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
opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls), urllib.request.HTTPCookieProcessor())


def http(path, body=None):
    r = urllib.request.Request(f"https://127.0.0.1:{port}{path}", None if body is None else json.dumps(body).encode(), {"Content-Type": "application/json"})
    with opener.open(r, timeout=60) as f:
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


def disk_test():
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


def upgrade_test(files):
    get = lambda path: json.loads(http("/api/v1/" + path))
    release = lambda: get("status")["release"]
    actions = lambda: [e["action"] for e in get("audit")]

    def test_key():
        """The image only trusts its own key, so add the one of this test."""
        with open(f"{files}/key.pub") as f:
            run(f"mkdir -p /run/systemd/system/phoenixd.service.d; echo {f.read()} > /run/test-key; "
                "printf '[Service]\\nEnvironment=PHOENIX_UPGRADE_KEYS=/run/test-key\\n' > /run/systemd/system/phoenixd.service.d/test.conf; "
                "systemctl daemon-reload; systemctl restart phoenixd")
        wait("login", login)

    def upload(name):
        with open(f"{files}/{name}", "rb") as f:
            r = urllib.request.Request("https://127.0.0.1:%d/api/v1/releases" % port, f, {"Content-Length": str(os.path.getsize(f.name))}, method="POST")
            try:
                with opener.open(r, timeout=300) as a:
                    return json.loads(a.read())
            except urllib.error.HTTPError as e:
                return json.loads(e.read())

    def restart():
        before = run("cat /proc/sys/kernel/random/boot_id")
        http("/api/v1/restart", {})
        began = time.time()
        # Agent and web interface go away and come back.
        wait("restart", lambda: run("cat /proc/sys/kernel/random/boot_id") != before)
        wait("login after the restart", login)
        print(f"release {release()} after {time.time() - began:.0f} s", flush=True)

    config = get("candidate")
    assert config["hostname"] == "fw7" and config["interfaces"][0]["address"] == "10.0.2.15/24", config
    assert config["routes"][0]["gateway"] == "10.0.2.2", config
    assert "First login" not in open(serial, errors="replace").read()
    first = release()
    assert upload("good")["error"] == "the signature is not valid"
    test_key()
    began = time.time()
    assert upload("good") == {"version": "99.1"}
    print(f"installed in {time.time() - began:.0f} s", flush=True)
    assert "already installed" in upload("good")["error"]
    assert [(r["version"], r["running"], r["next"]) for r in get("releases")] == [("99.1", False, True), (first, True, False)]
    restart()
    assert release() == "99.1" and "release started" in actions()
    wait("marked as good", lambda: run("systemctl is-active systemd-bless-boot"))
    assert get("status")["running"] == 1, "the configuration stays"

    test_key()
    assert upload("broken") == {"version": "99.2"}
    restart()
    assert release() == "99.1", "a broken release returns by itself"
    wait("report", lambda: "release failed" in actions())
    wait("cleaned up", lambda: [r["version"] for r in get("releases")] == ["99.1", first])

    old = next(r["number"] for r in get("releases") if r["version"] == first)
    http(f"/api/v1/releases/{old}/choose", {})
    restart()
    assert release() == first
    assert run("systemctl --failed --no-legend").strip() == ""
    run("df -h / /boot | cat; ls /boot/loader/entries; cat /boot/loader/loader.conf")


try:
    start = time.time()
    wait("web interface", lambda: "Phoenix FW" in http("/"))
    print(f"reachable after {time.time() - start:.0f} s")
    if mode == "disk":
        text = wait("password on console", lambda: re.search(r"First login: admin / (\S+)", open(serial, errors="replace").read()))
        password = text[1]
    else:
        password = "password for the test"
    login = lambda: http("/api/v1/login", {"user": "admin", "password": password})
    login()
    print("the first login works")
    disk_test() if mode == "disk" else upgrade_test(sys.argv[3])
    print(f"PASS {mode}")
finally:
    vm.kill()
