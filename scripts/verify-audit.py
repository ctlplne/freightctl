#!/usr/bin/env python3
"""Verify a signed snapshot with stock OpenSSL and an independently trusted public key."""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import uuid

os.umask(0o077)
parser = argparse.ArgumentParser()
parser.add_argument("--export", required=True)
parser.add_argument("--trusted-key", required=True)
parser.add_argument("--tenant", required=True)
parser.add_argument("--partner", required=True)
parser.add_argument("--openssl", default="openssl")
parser.add_argument("--report-request", help="trusted selector JSON for an activity report snapshot")
args = parser.parse_args()

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON property")
        result[key] = value
    return result

def native(*arguments):
    result = subprocess.run([args.openssl, *arguments], capture_output=True, timeout=10)
    if result.returncode:
        raise ValueError("OpenSSL verification or public-key parsing failed")
    return result.stdout

def instant(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z", value):
        raise ValueError("invalid UTC instant")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo != timezone.utc:
        raise ValueError("instant is not UTC")
    return parsed

def identity(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError("invalid UUID identity")

def verify_report(snapshot, request):
    if set(snapshot) != {"format", "id", "report", "events", "protection_boundary"}:
        raise ValueError("unknown report snapshot properties")
    identity(snapshot["id"])
    if set(request) - {"from", "until", "kinds", "actor_id", "resource_id"} or not {"from", "until", "kinds"} <= set(request):
        raise ValueError("unknown trusted report selectors")
    from_at, until_at = instant(request["from"]), instant(request["until"])
    if not from_at < until_at or (until_at - from_at).total_seconds() > 31 * 86400:
        raise ValueError("invalid trusted report window")
    kinds = request["kinds"]
    if not isinstance(kinds, list) or not 1 <= len(kinds) <= 16 or any(not isinstance(k, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}", k) for k in kinds):
        raise ValueError("invalid trusted report kinds")
    kinds = sorted(set(kinds))
    for name in ("actor_id", "resource_id"):
        if name in request and request[name] != "":
            identity(request[name])
    report = snapshot["report"]
    required = {"profile", "tenant_id", "partner_id", "reader_actor_id", "from", "until", "observed_at", "observation", "source", "payloads", "counts", "total"}
    optional = {"actor_id", "resource_id"}
    if set(report) - required - optional or not required <= set(report):
        raise ValueError("unknown report properties")
    if report["profile"] != "event-activity-counts-v1" or report["observation"] != "repeatable-read-snapshot" or report["source"] != "events" or report["payloads"] != "omitted":
        raise ValueError("unsupported report claim")
    if report["tenant_id"] != args.tenant or report["partner_id"] != args.partner:
        raise ValueError("report scope differs")
    identity(report["reader_actor_id"])
    instant(report["observed_at"])
    if instant(report["from"]) != from_at or instant(report["until"]) != until_at:
        raise ValueError("report time selectors differ")
    for name in optional:
        if report.get(name, "") != request.get(name, ""):
            raise ValueError("report identity selector differs")
    counts = report["counts"]
    if not isinstance(counts, list) or len(counts) != len(kinds):
        raise ValueError("report count buckets differ")
    actual = dict.fromkeys(kinds, 0)
    events = snapshot["events"]
    if not isinstance(events, list) or len(events) > 100000:
        raise ValueError("report event bound exceeded")
    seen, previous = set(), None
    for event in events:
        if set(event) != {"event_id", "actor_id", "kind", "resource_id", "recorded_at"}:
            raise ValueError("unknown event metadata")
        for name in ("event_id", "actor_id", "resource_id"):
            identity(event[name])
        at = instant(event["recorded_at"])
        if event["event_id"] in seen or not from_at <= at < until_at or event["kind"] not in actual:
            raise ValueError("event duplicate or outside selectors")
        if request.get("actor_id") not in (None, "", event["actor_id"]) or request.get("resource_id") not in (None, "", event["resource_id"]):
            raise ValueError("event identity differs from selectors")
        order = (at, event["event_id"])
        if previous is not None and order <= previous:
            raise ValueError("event order differs")
        previous = order
        seen.add(event["event_id"])
        actual[event["kind"]] += 1
    for bucket, kind in zip(counts, kinds):
        if not isinstance(bucket, dict) or set(bucket) != {"kind", "count"} or bucket["kind"] != kind or type(bucket["count"]) is not int or bucket["count"] != actual[kind]:
            raise ValueError("report bucket does not recount signed events")
    if type(report["total"]) is not int or report["total"] != len(events):
        raise ValueError("report total does not recount signed events")
    return {"verified": True, "snapshot_id": snapshot["id"], "tenant_id": args.tenant, "partner_id": args.partner, "event_count": len(events), "counts": counts}

try:
    path = Path(args.export)
    if not path.is_file() or path.stat().st_size > 24 << 20:
        raise ValueError("export exceeds the verifier input bound")
    trusted = Path(args.trusted_key)
    if not trusted.is_file() or trusted.stat().st_size > 4096:
        raise ValueError("trusted public-key file exceeds its input bound")
    envelope = json.loads(path.read_bytes(), object_pairs_hook=unique_object)
    expected_format = "freightctl-activity-report-snapshot-v1" if args.report_request else "freightctl-audit-snapshot-v1"
    if set(envelope) != {"format", "payload_base64", "signature_base64", "public_key_pem", "key_sha256_der"} or envelope["format"] != expected_format:
        raise ValueError("unknown export envelope")
    payload = base64.b64decode(envelope["payload_base64"], validate=True)
    signature = base64.b64decode(envelope["signature_base64"], validate=True)
    if len(payload) > 16 << 20 or len(signature) != 64 or len(envelope["public_key_pem"]) > 4096:
        raise ValueError("payload, signature or public key violates the format bound")
    trusted_der = native("pkey", "-pubin", "-in", str(trusted), "-outform", "DER")
    description = native("pkey", "-pubin", "-in", str(trusted), "-text_pub", "-noout")
    if description.splitlines()[0] != b"ED25519 Public-Key:":
        raise ValueError("snapshot format requires an Ed25519 verification identity")
    if hashlib.sha256(trusted_der).hexdigest() != envelope["key_sha256_der"]:
        raise ValueError("export signing identity differs from the independently trusted key")
    with tempfile.TemporaryDirectory(prefix="freightctl-audit-verify-") as temporary:
        directory = Path(temporary)
        (directory / "payload").write_bytes(payload)
        (directory / "signature").write_bytes(signature)
        (directory / "embedded-public.pem").write_text(envelope["public_key_pem"])
        embedded_der = native("pkey", "-pubin", "-in", str(directory / "embedded-public.pem"), "-outform", "DER")
        if embedded_der != trusted_der:
            raise ValueError("embedded identity differs from the trusted key")
        native("pkeyutl", "-verify", "-pubin", "-inkey", str(trusted), "-rawin", "-in", str(directory / "payload"), "-sigfile", str(directory / "signature"))
    snapshot = json.loads(payload, object_pairs_hook=unique_object)
    if snapshot["format"] != envelope["format"]:
        raise ValueError("snapshot format differs from envelope")
    if args.report_request:
        request_path = Path(args.report_request)
        if not request_path.is_file() or request_path.stat().st_size > 8 << 10:
            raise ValueError("trusted report selectors exceed the input bound")
        request = json.loads(request_path.read_bytes(), object_pairs_hook=unique_object)
        result = verify_report(snapshot, request)
        result.update({"payload_sha256": hashlib.sha256(payload).hexdigest(), "key_sha256_der": envelope["key_sha256_der"], "openssl": native("version").decode().strip(), "boundary": "Authenticates selected rows and recounts them against trusted selectors. Does not prove database history before export, protected retention, or receiver consumption."})
        print(json.dumps(result, indent=2))
        raise SystemExit(0)
    if snapshot["tenant_id"] != args.tenant or snapshot["partner_id"] != args.partner:
        raise ValueError("snapshot format or expected resource scope differs")
    if str(uuid.UUID(snapshot["id"])) != snapshot["id"]:
        raise ValueError("invalid snapshot identity")
    events = snapshot["events"]
    if not isinstance(events, list) or len(events) > 100000 or snapshot["event_count"] != len(events):
        raise ValueError("snapshot event count differs")
    seen = set()
    for event in events:
        for field in ("id", "actor_id", "resource_id"):
            if str(uuid.UUID(event[field])) != event[field]:
                raise ValueError("invalid event reference")
        if event["id"] in seen or not re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,127}", event["kind"]):
            raise ValueError("duplicate or invalid event")
        seen.add(event["id"])
    print(json.dumps({"verified": True, "snapshot_id": snapshot["id"], "tenant_id": args.tenant, "partner_id": args.partner, "event_count": len(events), "payload_sha256": hashlib.sha256(payload).hexdigest(), "key_sha256_der": envelope["key_sha256_der"], "openssl": native("version").decode().strip(), "boundary": "Authenticates this scoped snapshot against the supplied trust key. Does not prove database history before export, protected retention, or receiver consumption."}, indent=2))
except Exception as error:
    print(json.dumps({"verified": False, "error": str(error)}))
    raise SystemExit(1)
