#!/usr/bin/env python3
"""Put generated JSON schemas into an OpenAPI contract, keeping its order.

A contract test (for example TestShareContractMatchesTypesAndRoutes with
FREIGHTCTL_UPDATE_SHARE_CONTRACT=<file>) writes the schemas its Go types
produce. This replaces exactly those entries under components.schemas,
keeping every key the contract already has where it was, and rewrites the
file with two-space indentation, so the diff shows only what the types
changed. Review the diff.

Usage: merge-contract-schemas.py CONTRACT GENERATED
"""
import json
import sys
from pathlib import Path


def ordered(old, new):
    """new's content in old's order: keys old already has stay where they
    were, keys new adds go after them, keys new dropped go away; a list that
    holds the same items in another order keeps old's order."""
    if isinstance(old, dict) and isinstance(new, dict):
        out = {k: ordered(old[k], new[k]) for k in old if k in new}
        out.update({k: v for k, v in new.items() if k not in out})
        return out
    if isinstance(old, list) and isinstance(new, list):
        same = sorted(json.dumps(x, sort_keys=True) for x in old) == sorted(json.dumps(x, sort_keys=True) for x in new)
        return old if same else new
    return new


def merge(contract_path, generated_path):
    contract = Path(contract_path)
    document = json.loads(contract.read_text())
    generated = json.loads(Path(generated_path).read_text())
    schemas = document["components"]["schemas"]
    for name in generated:
        if name not in schemas:
            raise ValueError(f"{name} is not a schema of {contract_path}")
        schemas[name] = ordered(schemas[name], generated[name])
    contract.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    merge(sys.argv[1], sys.argv[2])
