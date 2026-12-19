#!/usr/bin/env python3
"""Validate every published HTTPS contract (docs/api/*.json) with the stock
openapi-spec-validator, independently of freightctl's own contract tests.

ELI5: freightctl's own tests check that each contract matches the Go types
and the routes the server registers. That is the author marking their own
homework. This script asks an outside referee, the python-openapi project's
validator, whether each file is a correct OpenAPI 3.1 document at all:
every $ref resolves, every path parameter is declared, and every schema is
valid JSON Schema. A client generator would trip over exactly these faults.

Run it with the pinned tool (see api-contract-validator.requirements.txt):

    python3 -m venv .cache/freightctl-openapi-venv
    .cache/freightctl-openapi-venv/bin/pip install --require-hashes --no-deps \
        --only-binary=:all: -r scripts/api-contract-validator.requirements.txt
    .cache/freightctl-openapi-venv/bin/python scripts/validate-api-contracts.py

It prints one line per contract and exits non-zero if any contract fails.
"""

import importlib.metadata
import json
import pathlib
import sys

from openapi_spec_validator import validate


def main() -> int:
    api = pathlib.Path(__file__).resolve().parent.parent / "docs" / "api"
    contracts = sorted(api.glob("*.json"))
    versions = ", ".join(f"{name} {importlib.metadata.version(name)}" for name in ("openapi-spec-validator", "openapi-schema-validator", "jsonschema"))
    print(f"stock validator: {versions}; Python {sys.version.split()[0]}")
    failed = 0
    operations = 0
    for contract in contracts:
        try:
            spec = json.loads(contract.read_text(encoding="utf-8"))
            if not str(spec.get("openapi", "")).startswith("3.1."):
                raise ValueError(f"not an OpenAPI 3.1 document: {spec.get('openapi')!r}")
            validate(spec, base_uri=contract.as_uri())
        except Exception as error:  # the validator raises several exception kinds
            failed += 1
            first = str(error).splitlines()[0] if str(error) else type(error).__name__
            print(f"FAIL {contract.name}: {first[:300]}")
            continue
        count = sum(1 for item in spec.get("paths", {}).values() for method in item if method in ("get", "put", "post", "delete", "patch"))
        operations += count
        print(f"OK   {contract.name}: {count} operations")
    print(f"{len(contracts) - failed} of {len(contracts)} contracts valid, {operations} operations in the valid ones")
    return 1 if failed or not contracts else 0


if __name__ == "__main__":
    sys.exit(main())
