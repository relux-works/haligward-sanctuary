#!/usr/bin/env bash
set -euo pipefail

# Thin fail-closed wrapper around the shared Axiloom Proof-to-Spec Pinning Tree
# verifier (`~/.axiloom/scripts/verify-proof-tree.sh`). Resolves the canonical
# verifier pair, independently verifies its SHA-256 against the pinned digest,
# rejects duplicate JSON keys in `lean/proof-manifest.json`, and executes THAT
# exact canonical verified wrapper.

EXPECTED_VERIFIER_SHA256="571bed04878dd26a7cc9c2b36704aebc55972715ee4466388d24c574f6826f8b"
SHARED_VERIFIER="${AXILOOM_VERIFY_PROOF_TREE:-$HOME/.axiloom/scripts/verify-proof-tree.sh}"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

SHARED_DIR="$(cd "$(dirname "$SHARED_VERIFIER")" && pwd -P)"
CANONICAL_SH="$SHARED_DIR/verify-proof-tree.sh"
CANONICAL_PY="$SHARED_DIR/verify_proof_tree.py"

if [ ! -x "$CANONICAL_SH" ] || [ ! -f "$CANONICAL_PY" ]; then
  echo "ERROR [VERIFIER_MISSING]: canonical verifier pair not found or not executable in $SHARED_DIR" >&2
  exit 1
fi

ACTUAL_SHA256="$(python3 - "$CANONICAL_SH" "$CANONICAL_PY" "$ROOT_DIR/lean/proof-manifest.json" <<'PY'
import hashlib, json, pathlib, sys
sh, py, mf = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
if mf.is_file():
    def reject_dupes(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                sys.stderr.write(f"ERROR [MANIFEST_DUPLICATE_KEY]: duplicate JSON key {k!r} in {mf}\n")
                sys.exit(1)
            out[k] = v
        return out
    json.loads(mf.read_text(), object_pairs_hook=reject_dupes)
lines = [
    f"verify-proof-tree.sh:{hashlib.sha256(sh.read_bytes()).hexdigest()}\n",
    f"verify_proof_tree.py:{hashlib.sha256(py.read_bytes()).hexdigest()}\n",
]
print(hashlib.sha256("".join(lines).encode("utf-8")).hexdigest())
PY
)"
if [ "$ACTUAL_SHA256" != "$EXPECTED_VERIFIER_SHA256" ]; then
  echo "ERROR [VERIFIER_SHA256_MISMATCH]: expected $EXPECTED_VERIFIER_SHA256, got $ACTUAL_SHA256 ($SHARED_DIR)" >&2
  exit 1
fi

exec "$CANONICAL_SH" --root "$ROOT_DIR" --strict-fspec --strict-shell-seam "$@"
