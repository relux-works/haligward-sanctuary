#!/usr/bin/env bash
set -euo pipefail

# Thin fail-closed wrapper around the shared Axiloom Proof-to-Spec Pinning Tree
# verifier (`~/.axiloom/scripts/verify-proof-tree.sh`). Independently hashes the
# canonical verifier pair BEFORE executing anything.

EXPECTED_VERIFIER_SHA256="571bed04878dd26a7cc9c2b36704aebc55972715ee4466388d24c574f6826f8b"
SHARED_VERIFIER="${AXILOOM_VERIFY_PROOF_TREE:-$HOME/.axiloom/scripts/verify-proof-tree.sh}"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

if [ ! -x "$SHARED_VERIFIER" ]; then
  echo "ERROR [VERIFIER_MISSING]: shared proof-tree verifier not found or not executable: $SHARED_VERIFIER" >&2
  exit 1
fi

SHARED_DIR="$(cd "$(dirname "$SHARED_VERIFIER")" && pwd)"
ACTUAL_SHA256="$(python3 - "$SHARED_DIR" <<'PY'
import hashlib, pathlib, sys
d = pathlib.Path(sys.argv[1])
lines = []
for name in ("verify-proof-tree.sh", "verify_proof_tree.py"):
    p = d / name
    if not p.is_file():
        sys.stderr.write(f"ERROR [VERIFIER_INCOMPLETE]: missing {p}\n")
        sys.exit(1)
    lines.append(f"{name}:{hashlib.sha256(p.read_bytes()).hexdigest()}\n")
print(hashlib.sha256("".join(lines).encode("utf-8")).hexdigest())
PY
)"
if [ "$ACTUAL_SHA256" != "$EXPECTED_VERIFIER_SHA256" ]; then
  echo "ERROR [VERIFIER_SHA256_MISMATCH]: expected $EXPECTED_VERIFIER_SHA256, got $ACTUAL_SHA256 ($SHARED_DIR)" >&2
  exit 1
fi

exec "$SHARED_VERIFIER" --root "$ROOT_DIR" --strict-fspec --strict-shell-seam "$@"
