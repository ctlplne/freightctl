#!/usr/bin/env python3
"""Upgrade a running installation while deliveries are queued and in flight.

GOAL section 17 asks for upgrades tested "with active and queued workloads",
and journey J11 for "upgrade with queued work". Think of changing a shop's
till software overnight: orders already taken must still go out exactly
once, the one being packed when the lights went off must be finished, not
packed twice, and yesterday's staff badges must still open the door.

The old release is the pushed commit OLD_COMMIT (schema 147), exported with
`git archive` (no checkout) and built offline against the existing module
cache. The new release is this working tree (schema 149). Both run as real
processes against one fresh task-owned PostgreSQL database, one custody
directory and a separate stock OpenSSH receiver on loopback:

1. Old release: init, enroll, HTTPS server, three accepted files (stock curl).
   Delivery Q is approved and queued. Delivery D stays a reviewed draft.
   Delivery A is approved and its old worker is killed (SIGKILL) after the
   receiver holds the complete staging file but before publication, so a
   live lease and fence 1 remain. Delivery U is published, but recording
   its success fails, so it stays publishing with its outcome uncertain.
2. A pre-upgrade backup: stock pg_dump of the database and a copy of the
   custody directory, both at the old schema.
3. Upgrade: the new release's init migrates 147 to 149 (a second init changes
   nothing). Every credential and delivery row is compared before and after.
4. New release: the old administrator token still authenticates through the
   new HTTPS server. A new worker delivers Q (fence 1). A new worker on A is
   refused while the old lease lives; after it expires, a new worker claims
   fence 2, stages its own file and publishes. After U's lease expires the
   new release marks it ambiguous, sends nothing, and a read-only reconcile
   finds the exact final file. D is approved with the new
   release and delivered. An independent stock sftp retrieval reads each
   final file; each exists once, the killed worker's staging file is kept,
   and repeating any worker sends nothing.
5. Rollback path: the pre-upgrade backup is restored with stock pg_restore
   into another fresh database with the custody copy, and the old release
   reads it. Rerunning the old worker on Q, which the backup still records
   as queued but which the new release already delivered, publishes nothing
   new: the reserved final name exists, so the intent blocks instead of
   sending a second copy.

Only synthetic bytes and loopback traffic. Fault triggers select this run's
generated tenant and intent only and are removed in finally. Raw output stays
under the ignored evidence/raw and .private directories.
"""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import io
import json
import os
import shutil
import signal
import socket
import subprocess
import tarfile
import time
import traceback
import uuid

OLD_COMMIT = "fca94345290ddb3cc3c1b3c4bcb88567b462b68c"
OLD_SCHEMA, NEW_SCHEMA = 147, 149

os.umask(0o077)
root = Path(__file__).resolve().parents[1]
os.chdir(root)
run_id = "upgrade-" + uuid.uuid4().hex
private = root / ".private" / run_id
private.mkdir(mode=0o700)
raw = root / "evidence/raw" / run_id
raw.mkdir(parents=True, mode=0o700)
old_bin = root / ".cache" / ("freightctl-upgrade-old-" + OLD_COMMIT[:8])
new_bin = root / ".cache" / "freightctl-upgrade-new"
databases = []
servers, logs, children, steps = {}, {}, [], []
started = time.monotonic()
fault_name = "freightctl_upgrade_fault_" + uuid.uuid4().hex
tenant, partner = str(uuid.uuid4()), str(uuid.uuid4())


def command(args, timeout=120, env=None, cwd=None):
    r = subprocess.run(args, capture_output=True, timeout=timeout, env=env, cwd=cwd)
    if r.returncode:
        raise RuntimeError(Path(args[0]).name + " failed: " + r.stderr.decode(errors="replace")[:1500])
    return r.stdout


def psql(database, text):
    return command(["docker", "exec", "-i", "freightctl-postgres-v1", "psql", "-X", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", database, "-At", "-c", text])


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start(name, args, port):
    logs[name] = (raw / (name + ".log")).open("ab")
    servers[name] = subprocess.Popen(args, stdout=logs[name], stderr=logs[name], start_new_session=True)
    for _ in range(200):
        if servers[name].poll() is not None:
            raise RuntimeError(name + " exited; inspect the retained log")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(name + " unavailable")


def stop(name):
    p = servers.pop(name, None)
    if p is not None:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGTERM)
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait(timeout=5)
    if name in logs:
        logs.pop(name).close()


def database_references(name):
    """Protected admin and runtime references for one task-owned database."""
    refs = {}
    for kind, source in (("admin", ".private/pg-admin.dsn"), ("runtime", ".private/pg-runtime.dsn")):
        value = (root / source).read_text().strip()
        head, _, tail = value.partition("/freightctl?")
        if not tail:
            raise RuntimeError("unexpected " + kind + " reference shape")
        path = private / (name + "-" + kind + ".dsn")
        path.write_text(head + "/" + name + "?" + tail)
        path.chmod(0o600)
        refs[kind] = path
    return refs


def create_database():
    name = "freightctl_upgrade_" + uuid.uuid4().hex
    psql("postgres", "CREATE DATABASE " + name)
    databases.append(name)
    return name, database_references(name)


def build_binaries():
    command(["sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=false", "-o", str(new_bin), "./cmd/freightctl"], timeout=900)
    if not old_bin.exists():
        source = root / ".cache" / ("freightctl-upgrade-src-" + OLD_COMMIT[:8])
        if source.exists():
            shutil.rmtree(source)
        source.mkdir(mode=0o700)
        archive = command(["git", "archive", "--format=tar", OLD_COMMIT], timeout=300)
        with tarfile.open(fileobj=io.BytesIO(archive)) as t:
            t.extractall(source, filter="data")
        env = dict(os.environ, GOCACHE=str(root / ".cache/go-build"), GOMODCACHE=str(root / ".cache/go-mod"), GOPATH=str(root / ".cache/go"),
                   GOTOOLCHAIN="go1.27.5", GOPROXY="off", GOFLAGS="-mod=readonly")
        try:
            command(["go", "build", "-trimpath", "-buildvcs=false", "-o", str(old_bin), "./cmd/freightctl"], timeout=900, env=env, cwd=source)
        finally:
            shutil.rmtree(source)
    old_v = json.loads(command([str(old_bin), "schema-version"]))["schema_version"]
    new_v = json.loads(command([str(new_bin), "schema-version"]))["schema_version"]
    if (old_v, new_v) != (OLD_SCHEMA, NEW_SCHEMA):
        raise RuntimeError(f"schema versions {old_v}->{new_v}, expected {OLD_SCHEMA}->{NEW_SCHEMA}")
    steps.append({"name": "two-releases-built", "old_commit": OLD_COMMIT, "old_schema": old_v, "new_schema": new_v,
                  "old_sha256": hashlib.sha256(old_bin.read_bytes()).hexdigest(), "new_sha256": hashlib.sha256(new_bin.read_bytes()).hexdigest()})


try:
    metadata = json.loads(command(["docker", "inspect", "freightctl-postgres-v1"]))[0]
    assert metadata["Config"]["Labels"]["freightctl.workspace"] == str(root)
    build_binaries()
    db, refs = create_database()
    storage = private / "custody"
    inbox = private / "inbox"
    inbox.mkdir(mode=0o700)
    selectors = ["--admin-dsn-file", str(refs["admin"]), "--dsn-file", str(refs["runtime"]), "--runtime-password-file", str(root / ".private/pg-runtime-password")]

    def run(binary, label, name, *extra, success=True, token=None, timeout=120, database_selectors=None):
        args = [str(binary), name, *(database_selectors or selectors), *map(str, extra)]
        if token is not None:
            args += ["--token-file", str(token)]
        r = subprocess.run(args, capture_output=True, timeout=timeout)
        (raw / (label + ".stdout")).write_bytes(r.stdout)
        (raw / (label + ".stderr")).write_bytes(r.stderr)
        steps.append({"name": label, "release": "old" if binary == old_bin else "new", "exit_code": r.returncode, "expected_success": success})
        if (r.returncode == 0) != success:
            raise RuntimeError(label + ": unexpected exit " + str(r.returncode) + " " + r.stderr.decode(errors="replace")[:1500])
        return json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip().startswith(b"{") else None

    # 1. The old release, with real work in three states.
    run(old_bin, "old-init", "init")
    owner = private / "owner.token"
    run(old_bin, "old-token", "token", token=owner)
    run(old_bin, "old-enroll", "enroll", "--tenant", tenant, "--partner", partner, token=owner)
    owner_hash = hashlib.sha256(owner.read_bytes().strip()).hexdigest()
    cert, tls_key = private / "localhost.crt", private / "localhost.key"
    command([str(old_bin), "dev-cert", "--cert", str(cert), "--key", str(tls_key)])
    http_port, receiver_port = free_port(), free_port()
    start("old-https", [str(old_bin), "serve", *selectors, "--listen", f"127.0.0.1:{http_port}", "--storage", str(storage), "--cert", str(cert), "--key", str(tls_key)], http_port)
    for label in ["receiver-host", "client"]:
        command(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(private / label)])
    (private / "authorized_keys").write_bytes((private / "client.pub").read_bytes())
    user = command(["id", "-un"]).decode().strip()  # the OS account for the isolated SSH fixture, never a Git identity
    config = private / "sshd_config"
    config.write_text(f"""Port {receiver_port}
ListenAddress 127.0.0.1
HostKey {private / 'receiver-host'}
PidFile {private / 'sshd.pid'}
AuthorizedKeysFile {private / 'authorized_keys'}
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
PermitRootLogin no
AllowUsers {user}
StrictModes yes
PermitTTY no
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
PermitTunnel no
Subsystem sftp internal-sftp
ForceCommand internal-sftp -d {inbox}
LogLevel VERBOSE
""")
    start("receiver", ["/usr/sbin/sshd", "-D", "-e", "-f", str(config)], receiver_port)
    known_hosts = private / "known_hosts"
    known_hosts.write_text(f"[127.0.0.1]:{receiver_port} " + (private / "receiver-host.pub").read_text())
    header = private / "owner.headers"
    header.write_bytes(b"Authorization: Bearer " + owner.read_bytes().strip() + b"\n")

    def accept(label, size):
        data = hashlib.sha256(label.encode()).digest() * (size // 32 + 1)
        data = data[:size]
        payload = private / (label + ".bin")
        payload.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        out = command(["curl", "--silent", "--show-error", "--fail", "--cacert", str(cert), "--max-time", "30", "--header", "@" + str(header),
                       "--header", "Idempotency-Key: upgrade-" + label, "--header", "X-File-Size: " + str(len(data)), "--header", "X-Content-SHA256: " + digest,
                       "--data-binary", "@" + str(payload), f"https://127.0.0.1:{http_port}/v1/tenants/{tenant}/partners/{partner}/files"])
        return json.loads(out)["file"], data

    common = ["--tenant", tenant, "--partner", partner, "--storage", str(storage)]

    def create(binary, label, file):
        request = {"file_id": file["id"], "address": f"127.0.0.1:{receiver_port}", "user": user, "directory": str(inbox), "filename": label + ".bin",
                   "host_public_file": str(private / "receiver-host.pub"), "key_file": str(private / "client"), "key_public_file": str(private / "client.pub")}
        path = private / (label + ".json")
        path.write_text(json.dumps(request))
        return run(binary, label + "-create", "delivery-create", *common, "--request-file", path, "--idempotency-key", label, token=owner)["delivery"]

    def approve(binary, label, d):
        return run(binary, label + "-approve", "delivery-approve", *common, "--delivery-id", d["id"], "--definition-hash", d["definition_hash"],
                   "--expected-revision", d["revision"], "--idempotency-key", label + "-approval", token=owner)["delivery"]

    def status(binary, label, d, database_selectors=None, storage_dir=None):
        extra = ["--tenant", tenant, "--partner", partner, "--storage", str(storage_dir or storage)]
        return run(binary, label, "delivery-status", *extra, "--delivery-id", d["id"], token=owner, database_selectors=database_selectors)

    def work(binary, label, d, success=True, database_selectors=None, storage_dir=None):
        extra = ["--tenant", tenant, "--partner", partner, "--storage", str(storage_dir or storage)]
        return run(binary, label, "delivery-work", *extra, "--delivery-id", d["id"], success=success, token=owner, timeout=150, database_selectors=database_selectors)

    def final(d):
        return inbox / (d["id"] + "-" + d["definition"]["filename"])

    files = {}
    for label, size in (("queued", 2 << 20), ("active", 3 << 20), ("draft", 1 << 20), ("uncertain", 3 << 19)):
        files[label] = accept(label, size)
    steps.append({"name": "stock-curl-accepted-under-old-release", "files": {k: {"size": len(v[1]), "sha256": v[0]["sha256"]} for k, v in files.items()}})
    queued = approve(old_bin, "queued", create(old_bin, "queued", files["queued"][0]))
    assert queued["state"] == "queued"
    draft = create(old_bin, "draft", files["draft"][0])
    assert draft["state"] == "draft"
    active = approve(old_bin, "active", create(old_bin, "active", files["active"][0]))
    # Hold this one intent at the publication step, then kill the old worker
    # once the receiver holds its complete staging file.
    psql(db, f"CREATE FUNCTION {fault_name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.tenant_id='{tenant}'::uuid AND NEW.delivery_id='{active['id']}'::uuid AND NEW.state='publishing' THEN PERFORM pg_sleep(20); END IF; RETURN NEW; END $$; CREATE TRIGGER {fault_name} BEFORE UPDATE ON delivery_intents FOR EACH ROW EXECUTE FUNCTION {fault_name}()")
    worker = subprocess.Popen([str(old_bin), "delivery-work", *selectors, *common, "--delivery-id", active["id"], "--token-file", str(owner)],
                              stdout=(raw / "old-active-worker.stdout").open("wb"), stderr=(raw / "old-active-worker.stderr").open("wb"))
    children.append(worker)
    size = len(files["active"][1])
    deadline = time.monotonic() + 30
    staged = []
    while time.monotonic() < deadline:
        staged = list(inbox.glob(".freightctl-" + active["id"] + "-*.partial"))
        if staged and staged[0].stat().st_size == size:
            break
        if worker.poll() is not None:
            raise RuntimeError("the old worker ended before it staged")
        time.sleep(0.02)
    assert staged and not final(active).exists()
    worker.kill()
    worker.wait(timeout=5)
    psql(db, f"DROP TRIGGER IF EXISTS {fault_name} ON delivery_intents; DROP FUNCTION IF EXISTS {fault_name}()")
    killed = status(old_bin, "old-active-after-kill", active)
    assert killed["state"] == "staging" and killed["fence"] == 1
    steps.append({"name": "old-worker-killed-after-staging", "exit_code": worker.returncode, "fence": killed["fence"]})
    # A fourth intent whose final name is published but whose success record
    # fails: the old release leaves it publishing, its outcome uncertain.
    uncertain = approve(old_bin, "uncertain", create(old_bin, "uncertain", files["uncertain"][0]))
    psql(db, f"CREATE FUNCTION {fault_name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.tenant_id='{tenant}'::uuid AND NEW.delivery_id='{uncertain['id']}'::uuid AND NEW.state='succeeded' THEN RAISE EXCEPTION 'task-owned simulated receipt commit failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER {fault_name} BEFORE UPDATE ON delivery_intents FOR EACH ROW EXECUTE FUNCTION {fault_name}()")
    work(old_bin, "old-uncertain-success-record-fails", uncertain, success=False)
    psql(db, f"DROP TRIGGER IF EXISTS {fault_name} ON delivery_intents; DROP FUNCTION IF EXISTS {fault_name}()")
    assert final(uncertain).read_bytes() == files["uncertain"][1]
    publishing = status(old_bin, "old-uncertain-publishing", uncertain)
    assert publishing["state"] == "publishing"
    stop("old-https")

    def snapshot(database):
        rows = {}
        rows["credentials"] = psql(database, f"SELECT actor_id,token_hash,array_to_string(permissions,','),namespace_root,authority_revision,account_revision,coalesce(revoked_at::text,'') FROM credentials WHERE tenant_id='{tenant}' ORDER BY actor_id").decode()
        rows["deliveries"] = psql(database, f"SELECT delivery_id,state,fence,definition_hash,revision FROM delivery_intents WHERE tenant_id='{tenant}' ORDER BY delivery_id").decode()
        rows["files"] = psql(database, f"SELECT file_id,sha256,size_bytes FROM files WHERE tenant_id='{tenant}' ORDER BY file_id").decode()
        return rows

    before = snapshot(db)
    assert owner_hash in before["credentials"]

    # 2. A pre-upgrade backup with stock tools.
    dump = private / "pre-upgrade.dump"
    with dump.open("wb") as out:
        r = subprocess.run(["docker", "exec", "freightctl-postgres-v1", "pg_dump", "-U", "postgres", "-Fc", "-d", db], stdout=out, stderr=subprocess.PIPE, timeout=300)
    if r.returncode:
        raise RuntimeError("pg_dump failed: " + r.stderr.decode(errors="replace")[:500])
    backup_storage = private / "custody-pre-upgrade"
    shutil.copytree(storage, backup_storage, symlinks=True)
    steps.append({"name": "pre-upgrade-backup", "dump_sha256": hashlib.sha256(dump.read_bytes()).hexdigest(), "dump_bytes": dump.stat().st_size})

    # 3. Upgrade.
    run(new_bin, "new-init", "init")
    run(new_bin, "new-init-again", "init")
    schema = int(psql(db, "SELECT max(version) FROM freightctl_schema").decode().strip())
    assert schema == NEW_SCHEMA, schema
    after = snapshot(db)
    assert after == before, "the upgrade changed existing credential, delivery or file rows"
    renewable = psql(db, f"SELECT count(*) FILTER (WHERE renewable) FROM credentials WHERE tenant_id='{tenant}'").decode().strip()
    assert renewable == "0"
    steps.append({"name": "upgrade-preserves-rows", "schema": schema, "credential_rows": before["credentials"].count("\n"), "delivery_rows": before["deliveries"].count("\n")})

    # 4. New release.
    start("new-https", [str(new_bin), "serve", *selectors, "--listen", f"127.0.0.1:{http_port}", "--storage", str(storage), "--cert", str(cert), "--key", str(tls_key)], http_port)
    identity = json.loads(command(["curl", "--silent", "--show-error", "--fail", "--cacert", str(cert), "--max-time", "15", "--header", "@" + str(header),
                                   f"https://127.0.0.1:{http_port}/v1/tenants/{tenant}/partners/{partner}/identity"]))
    assert identity.get("tenant_id", identity.get("tenant")) == tenant
    steps.append({"name": "old-token-authenticates-through-new-release"})
    done = work(new_bin, "new-delivers-queued", queued)
    assert done["state"] == "succeeded" and done["fence"] == 1 and final(queued).read_bytes() == files["queued"][1]
    work(new_bin, "new-refused-under-old-lease", active, success=False)
    work(new_bin, "new-refused-under-old-publishing-lease", uncertain, success=False)
    remaining = float(psql(db, f"SELECT greatest(0,max(extract(epoch FROM lease_until-clock_timestamp()))) FROM delivery_intents WHERE tenant_id='{tenant}' AND delivery_id IN ('{active['id']}','{uncertain['id']}')").decode().strip() or 0)
    time.sleep(remaining + 0.3)
    unsure = work(new_bin, "new-marks-old-publication-ambiguous", uncertain)
    assert unsure["state"] == "ambiguous" and unsure["fence"] == publishing["fence"]
    reconciled = run(new_bin, "new-read-only-reconcile", "delivery-reconcile", *common, "--delivery-id", uncertain["id"], token=owner)
    assert reconciled["state"] == "succeeded" and reconciled["observation"]["reconciled"] and not reconciled["observation"]["file_fsync_acknowledged"]
    assert final(uncertain).read_bytes() == files["uncertain"][1]
    recovered = work(new_bin, "new-recovers-killed-old-worker", active)
    assert recovered["state"] == "succeeded" and recovered["fence"] == 2 and final(active).read_bytes() == files["active"][1]
    assert staged[0].exists(), "the old worker's staging file must be retained"
    approved = approve(new_bin, "draft", draft)
    assert approved["state"] == "queued"
    sent = work(new_bin, "new-delivers-draft-approved-after-upgrade", draft)
    assert sent["state"] == "succeeded" and final(draft).read_bytes() == files["draft"][1]
    for label, d in (("queued", queued), ("active", active), ("draft", draft), ("uncertain", uncertain)):
        work(new_bin, "new-no-resend-" + label, d, success=False)
    received = {}
    batch = private / "retrieve.batch"
    lines = []
    for label, d in (("queued", queued), ("active", active), ("draft", draft), ("uncertain", uncertain)):
        target = private / ("retrieved-" + label + ".bin")
        lines.append(f"get {final(d)} {target}")
        received[label] = target
    batch.write_text("\n".join(lines) + "\n")
    command(["sftp", "-F", "/dev/null", "-P", str(receiver_port), "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=" + str(known_hosts),
             "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-i", str(private / "client"), "-b", str(batch), user + "@127.0.0.1"])
    for label, target in received.items():
        assert target.read_bytes() == files[label][1], label
    published = sorted(p.name for p in inbox.iterdir() if not p.name.startswith("."))
    assert len(published) == 4, published
    steps.append({"name": "independent-stock-sftp-retrieval", "published": len(published), "retained_staging": len(list(inbox.glob(".freightctl-*.partial")))})
    stop("new-https")

    # 5. Rollback path: restore the pre-upgrade backup for the old release.
    restored, restored_refs = create_database()
    r = subprocess.run(["docker", "exec", "-i", "freightctl-postgres-v1", "pg_restore", "-U", "postgres", "--single-transaction", "--exit-on-error", "-d", restored],
                       stdin=dump.open("rb"), capture_output=True, timeout=300)
    if r.returncode:
        raise RuntimeError("pg_restore failed: " + r.stderr.decode(errors="replace")[:800])
    restored_selectors = ["--admin-dsn-file", str(restored_refs["admin"]), "--dsn-file", str(restored_refs["runtime"]), "--runtime-password-file", str(root / ".private/pg-runtime-password")]
    restored_schema = int(psql(restored, "SELECT max(version) FROM freightctl_schema").decode().strip())
    assert restored_schema == OLD_SCHEMA
    back = status(old_bin, "rollback-old-reads-queued", queued, database_selectors=restored_selectors, storage_dir=backup_storage)
    assert back["state"] == "queued"
    blocked = work(old_bin, "rollback-old-worker-no-second-copy", queued, database_selectors=restored_selectors, storage_dir=backup_storage)
    assert blocked["state"] == "blocked", blocked["state"]
    assert final(queued).read_bytes() == files["queued"][1]
    assert sorted(p.name for p in inbox.iterdir() if not p.name.startswith(".")) == published
    steps.append({"name": "rollback-restore-runs-old-release-without-duplicate", "schema": restored_schema, "queued_after_restore_state": blocked["state"]})
    state, failure = "passed", None
except Exception:
    state, failure = "failed", traceback.format_exc()
finally:
    for p in children:
        if p.poll() is None:
            p.kill()
            p.wait(timeout=5)
    for name in list(servers):
        stop(name)
    for name in databases:
        try:
            psql("postgres", f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        except Exception:
            if failure is None:
                state, failure = "failed", traceback.format_exc()

manifest = {
    "schema_version": 1,
    "kind": "freightctl-upgrade-with-queued-and-active-work-v1",
    "state": state,
    "observed_at": datetime.now(timezone.utc).isoformat(),
    "new_commit": subprocess.check_output(["git", "rev-parse", "HEAD"]).decode().strip(),
    "old_commit": OLD_COMMIT,
    "duration_seconds": round(time.monotonic() - started, 3),
    "steps": steps,
    "failure": failure,
    "receiver": "stock OpenSSH sshd with internal-sftp on loopback, separate daemon, same machine",
}
(raw / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
print(str(raw / "manifest.json"), flush=True)
if failure:
    print(failure, flush=True)
raise SystemExit(0 if state == "passed" else 1)
