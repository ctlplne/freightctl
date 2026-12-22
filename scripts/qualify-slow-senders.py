#!/usr/bin/env python3
"""One slow sender must not hold up anyone else's uploads.

Think of a shop with one till: if the first customer counts out coins for
ten minutes, everybody waits. An upload is allowed to be slow, but only for
itself. This runs the built server against real PostgreSQL and storage with
two tenants. The first sends a file on a throttled line, once with stock
curl over HTTPS and once with stock OpenSSH sftp. While it is still
sending, the second tenant uploads over both protocols and must finish
quickly, a storage check must count the slow upload as arriving, and the
slow file must still arrive whole.

--binary runs another freightctl build (with its schema already in place)
instead of building this tree, to compare releases. Only synthetic bytes
and loopback traffic; raw output stays in ignored directories.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import time
import traceback
import uuid

os.umask(0o077)
root = Path(__file__).resolve().parents[1]
os.chdir(root)
parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--binary", type=Path, help="run this freightctl build instead of building the tree")
options = parser.parse_args()
run_id = "slow-senders-" + uuid.uuid4().hex
private = root / ".private" / run_id
private.mkdir(mode=0o700)
raw = root / "evidence/raw" / run_id
raw.mkdir(parents=True, mode=0o700)
# A quick upload must finish in QUICK seconds while the slow one, which
# takes far longer, is still sending.
QUICK, SLOW = 15.0, 25.0
processes, logs, measured = {}, [], []


def command(args, timeout=300):
    r = subprocess.run([str(a) for a in args], capture_output=True, timeout=timeout)
    if r.returncode:
        raise RuntimeError(Path(str(args[0])).name + " failed: " + r.stderr.decode(errors="replace")[:1000])
    return r.stdout


def start(name, args):
    log = (raw / (name + ".log")).open("ab")
    logs.append(log)
    processes[name] = subprocess.Popen([str(a) for a in args], stdout=log, stderr=log, start_new_session=True)
    return processes[name]


def stop(name):
    p = processes.pop(name, None)
    if p is not None and p.poll() is None:
        os.killpg(p.pid, signal.SIGTERM)
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait(timeout=5)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ready(name, port):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if processes[name].poll() is not None:
            raise RuntimeError(name + " exited; inspect its retained log")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(name + " unavailable")


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Tenant:
    def __init__(self, label):
        self.tenant, self.partner = str(uuid.uuid4()), str(uuid.uuid4())
        self.token, self.header, self.key = private / (label + ".token"), private / (label + ".headers"), private / (label + ".key")
        command([binary, "token", "--token-file", self.token])
        command([binary, "enroll", "--tenant", self.tenant, "--partner", self.partner, "--token-file", self.token])
        self.header.write_bytes(b"Authorization: Bearer " + self.token.read_bytes() + b"\n")
        command(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.key])
        scope = ["--tenant", self.tenant, "--partner", self.partner, "--token-file", self.token]
        command([binary, "ssh-key-enroll", *scope, "--ssh-public-file", str(self.key) + ".pub"])
        self.user = json.loads(command([binary, "identity", *scope]))["ssh_username"]

    def url(self, route):
        return f"https://127.0.0.1:{http_port}/v1/tenants/{self.tenant}/partners/{self.partner}{route}"

    def curl(self, path, data_file, digest, size, key, *extra):
        return ["curl", "--silent", "--show-error", "--cacert", cert, "--header", "@" + str(self.header), "--header", "Idempotency-Key: " + key,
                "--header", "X-File-Size: " + str(size), "--header", "X-Content-SHA256: " + digest, "--request", "PUT", "--upload-file", data_file,
                "--output", raw / (key + ".out"), "--write-out", "%{http_code}", *extra, self.url("/namespace/file?path=%2F" + path)]

    def sftp(self, batch, *extra):
        return ["sftp", "-F", "/dev/null", "-P", str(ssh_port), "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=" + str(known_hosts),
                "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-i", str(self.key), *extra, "-b", str(batch), self.user + "@127.0.0.1"]


def quick(label, args, slow):
    """Run one of the second tenant's uploads while slow is still sending."""
    if slow.poll() is not None:
        raise RuntimeError("the slow sender finished before " + label)
    began = time.monotonic()
    try:
        r = subprocess.run([str(a) for a in args], capture_output=True, timeout=SLOW * 4)
        code = r.returncode
        answer = r.stdout.decode()[-3:]
    except subprocess.TimeoutExpired:
        code, answer = "timeout", ""
    seconds = round(time.monotonic() - began, 2)
    ok = code == 0 and seconds <= QUICK and slow.poll() is None and (args[0] != "curl" or answer == "201")
    measured.append({"upload": label, "exit": code, "http_status": answer if args[0] == "curl" else None, "seconds": seconds,
                     "slow_sender_still_sending": slow.poll() is None, "held_up": not ok})
    return ok


state, failure = "failed", None
try:
    binary = options.binary.resolve(strict=True) if options.binary else root / ".cache" / "freightctl"
    if not options.binary:
        command(["sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=false", "-o", binary, "./cmd/freightctl"], timeout=900)
        command([binary, "init"])
    http_port, ssh_port = free_port(), free_port()
    storage, cert, tls_key = private / "custody", private / "localhost.crt", private / "localhost.key"
    command([binary, "dev-cert", "--cert", cert, "--key", tls_key])
    host_key, host_pub, known_hosts = private / "host.key", private / "host.pub", private / "known_hosts"
    command([binary, "ssh-host-keygen", "--ssh-host-key-file", host_key, "--ssh-public-file", host_pub])
    known_hosts.write_text(f"[127.0.0.1]:{ssh_port} " + host_pub.read_text())
    first, second = Tenant("first"), Tenant("second")
    limits = ["--storage", storage, "--max-file-bytes", 64 << 20, "--max-stored-bytes", 1 << 30]
    start("https", [binary, "serve", "--listen", f"127.0.0.1:{http_port}", "--cert", cert, "--key", tls_key, *limits])
    ready("https", http_port)
    start("sftp", [binary, "serve-sftp", "--listen", f"127.0.0.1:{ssh_port}", "--ssh-host-key-file", host_key, *limits])
    ready("sftp", ssh_port)
    small = secrets.token_bytes(1 << 20)
    small_file = private / "small.bin"
    small_file.write_bytes(small)
    held_up = []
    for protocol in ("https", "sftp"):
        data = secrets.token_bytes(int(SLOW * (128 << 10)))
        slow_file = private / ("slow-" + protocol + ".bin")
        slow_file.write_bytes(data)
        path = "slow-" + protocol + ".bin"
        if protocol == "https":
            slow = start("slow", first.curl(path, slow_file, sha(data), len(data), "slow-https", "--limit-rate", "128k", "--max-time", "85"))
        else:
            batch = private / "slow.batch"
            batch.write_text(f"put {slow_file} /{path}\n")
            slow = start("slow", first.sftp(batch, "-l", "1024"))  # kbit/s: 128 KiB/s
        time.sleep(4)
        batch = private / (protocol + "-quick.batch")
        batch.write_text(f"put {small_file} /quick-sftp-{protocol}.bin\n")
        for label, args in ((f"https while {protocol} is slow", second.curl(f"quick-https-{protocol}.bin", small_file, sha(small), len(small), "quick-" + protocol)),
                            (f"sftp while {protocol} is slow", second.sftp(batch))):
            if not quick(label, args, slow):
                held_up.append(label)
        report = json.loads(command(["curl", "--silent", "--show-error", "--cacert", cert, "--max-time", "30", "--header", "@" + str(first.header), first.url("/custody/reconcile")]))
        measured.append({"storage_check_while": protocol, "consistent": report["consistent"], "counts": report["counts"]})
        if slow.wait(timeout=SLOW * 6):
            raise RuntimeError("the slow sender's own upload failed over " + protocol)
        got = command(["curl", "--silent", "--show-error", "--cacert", cert, "--max-time", "60", "--header", "@" + str(first.header), first.url("/namespace/file?path=%2F" + path)])
        if sha(got) != sha(data):
            raise RuntimeError("the slow file changed on its way over " + protocol)
        processes.pop("slow")
        if not options.binary and (not report["consistent"] or report["counts"].get("receiving") != 1):
            raise RuntimeError(f"the storage check did not count the slow {protocol} upload as arriving: {report['counts']}")
    if held_up:
        raise RuntimeError("held up by another tenant's slow upload: " + "; ".join(held_up))
    state = "passed"
except Exception:
    failure = traceback.format_exc()
finally:
    for name in list(processes):
        stop(name)
    for log in logs:
        log.close()
    for p in (private / "small.bin", private / "slow-https.bin", private / "slow-sftp.bin"):
        p.unlink(missing_ok=True)
summary = {"schema_version": 1, "id": run_id, "state": state, "failure": failure, "measured": measured,
           "slow_file_seconds_at_least": SLOW, "quick_upload_limit_seconds": QUICK,
           "commit": command(["git", "rev-parse", "HEAD"]).decode().strip(), "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
           "ssh": subprocess.run(["ssh", "-V"], capture_output=True).stderr.decode().strip(), "curl": command(["curl", "--version"]).decode().splitlines()[0],
           "load_average": os.getloadavg()}
(raw / "manifest.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps({"state": state, "manifest": str((raw / "manifest.json").relative_to(root)), "measured": measured, "failure": failure}, indent=2))
raise SystemExit(state != "passed")
