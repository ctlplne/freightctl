#!/usr/bin/env python3
"""Verify the pinned SMB engine source/patch inventory; not runtime proof."""
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
DIRECTORY = ROOT / "third_party/go-smb2"
CHANGED = {"client.go", "go.mod", "go.sum"}
ADDED = {"freightctl_rename_test.go"}
OMITTED_REASONS = {"upstream test or test fixture; not built into freightctl",
                   "Kerberos initiator removed: freightctl authenticates with NTLMv2 only, and this drops the gokrb5 dependency",
                   "upstream repository automation", "build-ignored code generator for ntstatus.go; not compiled"}


def tree(directory):
    return {p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file() or p.is_symlink()}


def verify(directory=DIRECTORY):
    data = json.loads((directory / "UPSTREAM.json").read_text())
    if (data.get("module") != "github.com/cloudsoda/go-smb2" or data.get("version") != "v0.0.0-20261105190815-95be04a983b8"
            or data.get("commit") != "95be04a983b8770c7255d547aa02ee384e9882c7"):
        raise ValueError("SMB upstream identity differs")
    entries, omitted = data["files"], data["omitted_files"]
    if not isinstance(entries, list) or len(entries) != 48 or not isinstance(omitted, list) or len(omitted) != 35:
        raise ValueError("SMB upstream inventory differs")
    names, changed, seen = set(), set(), set()
    for row in entries + omitted:
        name = row["path"]
        if name in seen or not re.fullmatch(r"(\.github/)?(internal/[a-z0-9]+/(testdata/)?)?[A-Za-z0-9_.]+(/[A-Za-z0-9_.]+)?", name) or ".." in name:
            raise ValueError("unsafe or duplicate SMB upstream path")
        seen.add(name)
        if not re.fullmatch(r"[a-f0-9]{64}", row["upstream_sha256"]):
            raise ValueError("invalid SMB source hash")
    for row in omitted:
        if row["reason"] not in OMITTED_REASONS or (row["path"].endswith("_test.go") and "test" not in row["reason"]):
            raise ValueError("SMB omission reason differs")
        if (directory / row["path"]).exists():
            raise ValueError("omitted SMB file is present")
    for row in entries:
        name = row["path"]
        names.add(name)
        if not re.fullmatch(r"[a-f0-9]{64}", row["local_sha256"]):
            raise ValueError("invalid SMB source hash")
        if row["upstream_sha256"] != row["local_sha256"]:
            changed.add(name)
        path = directory / name
        if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != row["local_sha256"]:
            raise ValueError("SMB source bytes differ")
    if changed != CHANGED:
        raise ValueError("SMB patch scope differs")
    added = data["added_files"]
    if {row["path"] for row in added} != ADDED or len(added) != len(ADDED):
        raise ValueError("SMB additional test inventory differs")
    for row in added:
        path = directory / row["path"]
        if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != row["sha256"]:
            raise ValueError("SMB patch test bytes differ")
    if tree(directory) != names | ADDED | {"UPSTREAM.json", "FREIGHTCTL.md"}:
        raise ValueError("unrecorded SMB dependency input")
    print(f"Pinned SMB engine: {len(names)} upstream files, {len(CHANGED)} modified, {len(omitted)} omitted, 1 added test; BSD-2-Clause license preserved. No runtime claim inferred.")


if __name__ == "__main__":
    verify()
