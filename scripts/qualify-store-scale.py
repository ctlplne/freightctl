#!/usr/bin/env python3
"""A store with a million files must work like a small one.

Think of a warehouse. Nobody should have to walk past every shelf to learn
whether one more box fits, however full it gets. This runs the built server
against real PostgreSQL and storage and measures small uploads with stock
curl into an empty store. Then it adds a partner with as many recorded files
as --objects says, starts the server again and measures the same uploads
beside them. The server must find the right number of objects by itself, the
big partner's storage check must cover every file, and other partners must be
able to upload while it runs.

The big partner's records are written by the database administrator, since
uploading a million files one by one would measure only the uploads. Their
bytes are real files with the real seal, so the check compares real sizes
and hashes real bytes up to its budget. --binary runs another freightctl
build instead of this tree. Only synthetic bytes and loopback traffic; the
database, the store and the uploads are removed at the end.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import threading
import time
import traceback
import uuid

os.umask(0o077)
root = Path(__file__).resolve().parents[1]
os.chdir(root)
parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--binary", type=Path, help="run this freightctl build instead of building the tree")
parser.add_argument("--objects", type=int, default=100_000, help="recorded files of the big partner")
parser.add_argument("--uploads", type=int, default=200, help="small uploads per measurement")
parser.add_argument("--lanes", type=int, default=8, help="uploads at once")
options = parser.parse_args()
run_id = "store-scale-" + uuid.uuid4().hex
private = root / ".private" / run_id
private.mkdir(mode=0o700)
raw = root / "evidence/raw" / run_id
raw.mkdir(parents=True, mode=0o700)
storage, database = private / "custody", "freightctl_scale_" + run_id.rsplit("-", 1)[1]
psql = shutil.which("psql") or "/opt/homebrew/opt/libpq/bin/psql"
measured, server, log = {}, None, (raw / "server.log").open("ab")


def command(args, timeout=1800, data=None):
    r = subprocess.run([str(a) for a in args], capture_output=True, timeout=timeout, input=data)
    if r.returncode:
        raise RuntimeError(Path(str(args[0])).name + " failed: " + (r.stderr or r.stdout).decode(errors="replace")[:1000])
    return r.stdout


def sql(text):
    return command([psql, "--no-psqlrc", "-qAt", "-v", "ON_ERROR_STOP=1", (private / "admin.dsn").read_text()], data=text.encode()).decode().strip()


def reference(name):
    text = (root / ".private" / f"pg-{name}.dsn").read_text().strip()
    if "/freightctl?" not in text:
        raise RuntimeError("the development database reference has an unexpected form")
    return text


class Partner:
    def __init__(self, name):
        self.name, self.tenant, self.partner = name, str(uuid.uuid4()), str(uuid.uuid4())
        self.token, self.header = private / f"{name}.token", private / f"{name}.header"
        cli("token", "--token-file", self.token)
        cli("enroll", "--admin-dsn-file", private / "admin.dsn", "--tenant", self.tenant, "--partner", self.partner, "--token-file", self.token)
        self.header.write_text("Authorization: Bearer " + self.token.read_text() + "\n")

    def url(self, path):
        return f"https://127.0.0.1:{port}/v1/tenants/{self.tenant}/partners/{self.partner}{path}"

    def check(self):
        """This partner's storage check over HTTPS, and how long it took."""
        began = time.monotonic()
        out = command(["curl", "--silent", "--show-error", "--cacert", private / "tls.crt", "--max-time", "100", "--header", "@" + str(self.header), self.url("/custody/reconcile")])
        return json.loads(out), time.monotonic() - began


def cli(*args):
    return command([binary, *args])


def start():
    global server
    began = time.monotonic()
    server = subprocess.Popen([str(a) for a in (binary, "serve", "--listen", f"127.0.0.1:{port}", "--storage", storage, "--cert", private / "tls.crt", "--key", private / "tls.key",
                               "--dsn-file", private / "runtime.dsn", "--metrics-token-file", private / "metrics.token", "--max-stored-bytes", 1 << 40, *ceiling)],
                              stdout=log, stderr=log, start_new_session=True)
    while subprocess.run(["curl", "-sf", "--cacert", str(private / "tls.crt"), f"https://127.0.0.1:{port}/readyz"], capture_output=True).returncode:
        if server.poll() is not None or time.monotonic() - began > 120:
            raise RuntimeError("the server did not become ready; see server.log")
        time.sleep(0.1)
    return time.monotonic() - began


def stop():
    global server
    if server is not None and server.poll() is None:
        os.killpg(server.pid, signal.SIGTERM)
        try:
            server.wait(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(server.pid, signal.SIGKILL)
            server.wait()
    server = None


def objects_seen():
    out = command(["curl", "--silent", "--fail-with-body", "--cacert", private / "tls.crt", "--max-time", "60", "--header", "@" + str(private / "metrics.header"), f"https://127.0.0.1:{port}/metrics"]).decode()
    return int(float(next(line.split()[-1] for line in out.splitlines() if line.startswith("freightctl_custody_objects "))))


def resident():
    return int(command(["ps", "-o", "rss=", "-p", server.pid]).decode()) // 1024


uploaded = 0


def upload(partner, label, count):
    """count files of 1 KiB, options.lanes at a time, with stock curl."""
    global uploaded
    transfers = []
    for i in range(count):
        data = f"{label} {i} ".encode().ljust(1024, b".")
        path = private / "up" / f"{label}-{i}"
        path.write_bytes(data)
        transfers.append("\n".join([f'url = "{partner.url("/files")}"', 'request = "POST"', f'data-binary = "@{path}"', f'header = "@{partner.header}"', f'header = "Idempotency-Key: {label}-{i}"', 'header = "X-File-Size: 1024"',
                                    f'header = "X-Content-SHA256: {hashlib.sha256(data).hexdigest()}"', 'header = "Content-Type: application/octet-stream"', f'cacert = "{private / "tls.crt"}"', 'output = "/dev/null"', "silent", 'write-out = "%{http_code} %{time_total}\\n"']))
    config = private / f"{label}.curl"
    config.write_text("\nnext\n".join(transfers) + "\n")
    began = time.monotonic()
    rows = [line.split() for line in command(["curl", "--parallel", "--parallel-max", str(options.lanes), "--config", config]).decode().splitlines() if line]
    took = time.monotonic() - began
    answers = {}
    for code, _ in rows:
        answers[code] = answers.get(code, 0) + 1
    waits = sorted(float(seconds) for _, seconds in rows)
    uploaded += answers.get("201", 0)
    measured[label] = {"uploads": count, "answers": answers, "files_per_second": round(count / took, 1), "median_ms": round(waits[len(waits) // 2] * 1000), "p95_ms": round(waits[int(len(waits) * 0.95)] * 1000)}
    print(json.dumps({label: measured[label]}), flush=True)
    if answers != {"201": count}:
        raise RuntimeError(f"{label}: uploads were answered {answers}")


state, failure = "failed", None
try:
    binary = options.binary or private / "freightctl"
    if options.binary is None:
        command(["sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=false", "-o", binary, "./cmd/freightctl"])
    command([psql, reference("admin").replace("/freightctl?", "/postgres?", 1), "-qc", f"CREATE DATABASE {database} TEMPLATE template0"])
    for name in ("admin", "runtime"):
        (private / f"{name}.dsn").write_text(reference(name).replace("/freightctl?", f"/{database}?", 1))
    cli("init", "--admin-dsn-file", private / "admin.dsn", "--runtime-password-file", root / ".private/pg-runtime-password")
    cli("dev-cert", "--cert", private / "tls.crt", "--key", private / "tls.key")
    cli("token", "--token-file", private / "metrics.token")
    (private / "metrics.header").write_text("Authorization: Bearer " + (private / "metrics.token").read_text() + "\n")
    (private / "up").mkdir()
    # Builds from before the tally had a fixed ceiling and no such setting.
    unknown = subprocess.run([str(binary), "serve", "--max-stored-objects", "x"], capture_output=True).stderr
    ceiling = [] if b"not defined" in unknown else ["--max-stored-objects", options.objects + 100_000]
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    busy, big = Partner("busy"), Partner("big")
    start()
    upload(busy, "empty-store", options.uploads)
    stop()

    # The big partner's estate: sealed files, and their records.
    began, content = time.monotonic(), b"one of very many".ljust(64, b".")
    prefix = f"{storage}/{big.tenant}_{big.partner}_"
    for i in range(options.objects):
        handle = os.open(f"{prefix}00000000-0000-4000-8000-{i:012x}", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.write(handle, content)
        os.fchmod(handle, 0o400)
        os.close(handle)
    measured["files_written_seconds"] = round(time.monotonic() - began, 1)
    began = time.monotonic()
    scope, digest = f"'{big.tenant}'::uuid,'{big.partner}'::uuid", hashlib.sha256(content).hexdigest()
    number = "('00000000-0000-4000-%s-'||lpad(to_hex(i),12,'0'))::uuid"
    sql(f"""SET session_replication_role=replica;SET synchronous_commit=off;
        INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload) SELECT {scope},{number % '9000'},c.actor_id,'FileAccepted',{number % '8000'},'{{}}' FROM generate_series(0,{options.objects - 1}) i, credentials c WHERE c.tenant_id='{big.tenant}';
        INSERT INTO files(tenant_id,partner_id,file_id,size_bytes,sha256,policy,accepted_event_id) SELECT {scope},{number % '8000'},{len(content)},'{digest}','integrity-only-v1',{number % '9000'} FROM generate_series(0,{options.objects - 1}) i;
        ANALYZE files;ANALYZE events;""")
    measured["records_written_seconds"] = round(time.monotonic() - began, 1)
    print(json.dumps({k: v for k, v in measured.items() if k.endswith("seconds")}), flush=True)

    began = time.monotonic()
    measured["ready_seconds"] = round(start(), 1)
    expected = options.objects + uploaded
    while (seen := objects_seen()) != expected:
        if time.monotonic() - began > 1200:
            raise RuntimeError(f"the server counts {seen} objects, the store has {expected}")
        time.sleep(0.5)
    measured["recounted_seconds_after_start"] = round(time.monotonic() - began, 1)
    print(json.dumps({"ready": measured["ready_seconds"], "recounted": measured["recounted_seconds_after_start"]}), flush=True)
    upload(busy, "beside-many", options.uploads)
    report, took = busy.check()
    measured["small_partner_check"] = {"seconds": round(took, 1), "consistent": report.get("consistent"), "counts": report.get("counts")}
    if not report.get("consistent") or sum(report["counts"].values()) != uploaded:
        raise RuntimeError("the small partner's storage check: " + json.dumps(report)[:300])

    # The big partner's check runs while the busy one goes on uploading. A web
    # request has 75 seconds; a machine too slow for that must say so, and the
    # command line then finishes the job.
    result = {}

    def check():
        try:
            result["report"], result["seconds"] = big.check()
        except Exception as e:
            result["report"], result["seconds"] = {"error": str(e)}, 0
    checking = threading.Thread(target=check)
    checking.start()
    upload(busy, "during-the-big-check", options.uploads)
    checking.join()
    report = result["report"]
    measured["big_partner_check"] = {"seconds": round(result["seconds"], 1), **{k: report[k] for k in ("error", "consistent", "counts", "hashed_bytes") if k in report}}
    if report.get("error") not in (None, "storage_check_too_long") or "counts" in report and sum(report["counts"].values()) != options.objects:
        raise RuntimeError("the big partner's storage check: " + json.dumps(report)[:300])
    began = time.monotonic()
    report = json.loads(cli("reconcile", "--dsn-file", private / "runtime.dsn", "--tenant", big.tenant, "--partner", big.partner, "--token-file", big.token, "--storage", storage, "--max-stored-bytes", 1 << 40, "--reconcile-max-bytes", 1 << 40))
    measured["big_partner_check_on_the_command_line"] = {"seconds": round(time.monotonic() - began, 1), **{k: report[k] for k in ("consistent", "counts", "hashed_bytes")}}
    if not report["consistent"] or report["counts"] != {"verified": options.objects}:
        raise RuntimeError("the big partner's check on the command line: " + json.dumps(report)[:300])
    measured["server_resident_mib"] = resident()
    if objects_seen() != options.objects + uploaded:
        raise RuntimeError("the tally lost count")
    state = "passed"
except Exception:
    failure = traceback.format_exc()
finally:
    stop()
    log.close()
    if (private / "admin.dsn").exists():
        subprocess.run([psql, reference("admin").replace("/freightctl?", "/postgres?", 1), "-qc", f"DROP DATABASE IF EXISTS {database} WITH (FORCE)"], capture_output=True)
summary = {"schema_version": 1, "id": run_id, "state": state, "failure": failure, "objects": options.objects, "lanes": options.lanes, "measured": measured,
           "commit": command(["git", "rev-parse", "HEAD"]).decode().strip(), "binary_sha256": hashlib.sha256(Path(binary).read_bytes()).hexdigest(), "curl": command(["curl", "--version"]).decode().splitlines()[0], "load_average": os.getloadavg()}
shutil.rmtree(private)
(raw / "manifest.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps({"state": state, "manifest": str((raw / "manifest.json").relative_to(root)), "measured": measured, "failure": failure}, indent=2))
raise SystemExit(state != "passed")
