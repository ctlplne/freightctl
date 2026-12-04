#!/usr/bin/env python3
"""Real temporary-file source-pin refusal checks; no protocol qualification."""
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("engine", ROOT / "scripts/check-smb-engine.py")
engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine)


class SMBEngineSourceContracts(unittest.TestCase):
    def fixture(self):
        tmp = tempfile.TemporaryDirectory(prefix="freightctl-smb-pin-")
        self.addCleanup(tmp.cleanup)
        target = Path(tmp.name) / "engine"
        shutil.copytree(engine.DIRECTORY, target)
        return target

    def test_current_source_pin(self):
        engine.verify()

    def test_modified_runtime_bytes_refuse(self):
        for name in ("conn.go", "client.go", "internal/ntlm/client.go"):
            with self.subTest(name=name):
                target = self.fixture()
                with (target / name).open("a") as f:
                    f.write("\n// unexpected source mutation\n")
                with self.assertRaises(ValueError):
                    engine.verify(target)

    def test_missing_license_restored_omission_and_unlisted_files_refuse(self):
        for mutation in ("license", "kerberos", "additional", "nested"):
            with self.subTest(mutation=mutation):
                target = self.fixture()
                if mutation == "license":
                    (target / "LICENSE").unlink()
                elif mutation == "kerberos":
                    (target / "krb5.go").write_text("package smb2\n")
                elif mutation == "additional":
                    (target / "unrecorded.go").write_text("package smb2\n")
                else:
                    (target / "internal/ntlm/extra.go").write_text("package ntlm\n")
                with self.assertRaises(ValueError):
                    engine.verify(target)

    def test_widened_patch_scope_or_identity_refuses(self):
        for mutation in ("scope", "commit", "reason"):
            with self.subTest(mutation=mutation):
                target = self.fixture()
                data = json.loads((target / "UPSTREAM.json").read_text())
                if mutation == "scope":
                    row = next(r for r in data["files"] if r["path"] == "conn.go")
                    row["upstream_sha256"] = "0" * 64
                elif mutation == "commit":
                    data["commit"] = "0" * 40
                else:
                    data["omitted_files"][0]["reason"] = "convenient"
                (target / "UPSTREAM.json").write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    engine.verify(target)

    def test_source_symlink_refuses(self):
        target = self.fixture()
        (target / "conn.go").unlink()
        (target / "conn.go").symlink_to(engine.DIRECTORY / "conn.go")
        with self.assertRaises(ValueError):
            engine.verify(target)


if __name__ == "__main__":
    unittest.main(verbosity=2)
