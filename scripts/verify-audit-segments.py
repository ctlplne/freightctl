#!/usr/bin/env python3
"""Verify a segmented signed audit export with stock OpenSSL and an independently trusted key.

Like checking the numbered pages of a ledger copied a few at a time: every
segment must carry a valid signature by the trusted key, follow the one
before it (its digest, its last event and the running event count), hold
its events in recorded order, and the last must say the export is
complete. The directory must hold exactly the index and the segments it
lists.
"""
import argparse
import base64
from datetime import datetime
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
parser.add_argument("--segments-dir", required=True)
parser.add_argument("--trusted-key", required=True)
parser.add_argument("--tenant", required=True)
parser.add_argument("--partner", required=True)
parser.add_argument("--openssl", default="openssl")
args = parser.parse_args()

SEGMENT_KEYS = {"format", "id", "export_id", "sequence", "tenant_id", "partner_id", "snapshot_at", "after", "prior_event_count",
                "previous_segment_sha256", "event_count", "events", "last", "complete", "protection_boundary"}
EVENT_KEYS = {"id", "actor_id", "kind", "resource_id", "payload", "happened_at"}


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


def identity(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError("invalid UUID identity")
    return value


def instant(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z", value):
        raise ValueError("invalid UTC instant")
    whole, _, fraction = value[:-1].partition(".")
    return datetime.fromisoformat(whole + "+00:00"), int((fraction + "000000000")[:9])


def cursor(value):
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"recorded_at", "event_id"}:
        raise ValueError("invalid cursor")
    return (instant(value["recorded_at"]), identity(value["event_id"]))


def read_json(path, bound):
    if not path.is_file() or path.is_symlink() or path.stat().st_size > bound:
        raise ValueError(f"{path.name} is missing or exceeds its input bound")
    return json.loads(path.read_bytes(), object_pairs_hook=unique_object)


try:
    directory = Path(args.segments_dir)
    identity(args.tenant)
    identity(args.partner)
    index = read_json(directory / "audit-segments.json", 16 << 20)
    if set(index) != {"profile", "export_id", "tenant_id", "partner_id", "event_count", "segments"} or index["profile"] != "freightctl-audit-segments-index-v1":
        raise ValueError("unknown segment index")
    export_id = identity(index["export_id"])
    if index["tenant_id"] != args.tenant or index["partner_id"] != args.partner:
        raise ValueError("index scope differs from the expected tenant and partner")
    segments = index["segments"]
    if not isinstance(segments, list) or not 1 <= len(segments) <= 100000:
        raise ValueError("segment list bound")
    listed = {"audit-segments.json"} | {entry.get("file") for entry in segments if isinstance(entry, dict)}
    present = {p.name for p in directory.iterdir()}
    if present != listed:
        raise ValueError("the directory holds files the index does not list, or lacks one it lists")
    trusted = Path(args.trusted_key)
    if not trusted.is_file() or trusted.stat().st_size > 4096:
        raise ValueError("trusted public-key file exceeds its input bound")
    trusted_der = native("pkey", "-pubin", "-in", str(trusted), "-outform", "DER")
    if native("pkey", "-pubin", "-in", str(trusted), "-text_pub", "-noout").splitlines()[0] != b"ED25519 Public-Key:":
        raise ValueError("segments require an Ed25519 verification identity")
    fingerprint = hashlib.sha256(trusted_der).hexdigest()
    previous_digest, previous_last, running, seen = "", None, 0, set()
    with tempfile.TemporaryDirectory(prefix="freightctl-audit-segments-") as temporary:
        work = Path(temporary)
        for number, entry in enumerate(segments, start=1):
            if not isinstance(entry, dict) or set(entry) != {"file", "sequence", "event_count", "payload_sha256", "complete"}:
                raise ValueError("unknown index entry")
            if entry["file"] != f"audit-segment-{number:06d}.json" or entry["sequence"] != number:
                raise ValueError("segments are out of order or misnamed")
            envelope = read_json(directory / entry["file"], 24 << 20)
            if set(envelope) != {"format", "payload_base64", "signature_base64", "public_key_pem", "key_sha256_der"} or envelope["format"] != "freightctl-audit-segment-v1":
                raise ValueError("unknown segment envelope")
            payload = base64.b64decode(envelope["payload_base64"], validate=True)
            signature = base64.b64decode(envelope["signature_base64"], validate=True)
            if len(payload) > 16 << 20 or len(signature) != 64 or len(envelope["public_key_pem"]) > 4096 or envelope["key_sha256_der"] != fingerprint:
                raise ValueError("segment signature, payload or signing identity violates the format or trust")
            (work / "payload").write_bytes(payload)
            (work / "signature").write_bytes(signature)
            (work / "embedded.pem").write_text(envelope["public_key_pem"])
            if native("pkey", "-pubin", "-in", str(work / "embedded.pem"), "-outform", "DER") != trusted_der:
                raise ValueError("embedded identity differs from the trusted key")
            native("pkeyutl", "-verify", "-pubin", "-inkey", str(trusted), "-rawin", "-in", str(work / "payload"), "-sigfile", str(work / "signature"))
            digest = hashlib.sha256(payload).hexdigest()
            if digest != entry["payload_sha256"]:
                raise ValueError("index digest differs from the signed segment")
            segment = json.loads(payload, object_pairs_hook=unique_object)
            if set(segment) != SEGMENT_KEYS or segment["format"] != "freightctl-audit-segment-v1":
                raise ValueError("unknown segment properties")
            identity(segment["id"])
            instant(segment["snapshot_at"])
            if segment["export_id"] != export_id or segment["sequence"] != number or segment["tenant_id"] != args.tenant or segment["partner_id"] != args.partner:
                raise ValueError("segment belongs to another export, place or scope")
            if segment["previous_segment_sha256"] != previous_digest:
                raise ValueError("segment does not follow the one before it")
            after = cursor(segment["after"])
            if after != previous_last:
                raise ValueError("segment does not continue after the previous segment's last event")
            if type(segment["prior_event_count"]) is not int or segment["prior_event_count"] != running:
                raise ValueError("segment's recount of earlier events differs from what earlier segments held")
            events = segment["events"]
            if not isinstance(events, list) or type(segment["event_count"]) is not int or segment["event_count"] != len(events) or entry["event_count"] != len(events):
                raise ValueError("segment event count differs")
            order = after
            for event in events:
                if not isinstance(event, dict) or set(event) != EVENT_KEYS:
                    raise ValueError("unknown event properties")
                for field in ("id", "actor_id", "resource_id"):
                    identity(event[field])
                if event["id"] in seen or not re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,127}", event["kind"]):
                    raise ValueError("duplicate or invalid event")
                seen.add(event["id"])
                position = (instant(event["happened_at"]), event["id"])
                if order is not None and position <= order:
                    raise ValueError("events are not in recorded order after the segment's start")
                order = position
            if cursor(segment["last"]) != order:
                raise ValueError("segment's last event differs from its events")
            last = number == len(segments)
            if segment["complete"] is not last or entry["complete"] is not last:
                raise ValueError("only the last segment may say the export is complete, and it must")
            previous_digest, previous_last, running = digest, order, running + len(events)
    if type(index["event_count"]) is not int or index["event_count"] != running:
        raise ValueError("index event count differs from the segments")
    print(json.dumps({"verified": True, "export_id": export_id, "tenant_id": args.tenant, "partner_id": args.partner, "segments": len(segments), "event_count": running,
                      "key_sha256_der": fingerprint, "openssl": native("version").decode().strip(),
                      "boundary": "Authenticates every segment against the supplied trust key and their order, continuity and recounts. Does not prove database history before export, protected retention or receiver consumption."}, indent=2))
except Exception as error:
    print(json.dumps({"verified": False, "error": str(error)}))
    raise SystemExit(1)
