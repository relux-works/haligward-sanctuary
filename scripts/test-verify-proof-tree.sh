#!/usr/bin/env bash
set -euo pipefail

# End-to-end tamper-resistance suite for the Proof-to-Spec Pinning Tree verifier
# (`lean/proof-manifest.json`, `scripts/verify-proof-tree.sh`, `TOOL-004`).
#
# Copies tracked repository files via `git ls-files -z` into a private `0700`
# temporary directory and executes 14 negative tamper gates + 1 positive control
# against the bound remote build host (passed via `--remote <alias>` or
# `PROOF_TREE_REMOTE`). Never hardcodes hostnames or personal paths.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
REMOTE="${PROOF_TREE_REMOTE:-${RUST_TEST_REMOTE:-}}"
LOCAL_MODE=0
EXPECTED_VERIFIER_SHA256="571bed04878dd26a7cc9c2b36704aebc55972715ee4466388d24c574f6826f8b"
SHARED_VERIFIER="${AXILOOM_VERIFY_PROOF_TREE:-$HOME/.axiloom/scripts/verify-proof-tree.sh}"

while [ $# -gt 0 ]; do
  case "$1" in
    --remote) REMOTE="${2:-}"; shift 2 ;;
    --local) LOCAL_MODE=1; shift ;;
    *) echo "usage: $0 (--remote <build-host-alias> | --local)" >&2; exit 2 ;;
  esac
done

if [ "$LOCAL_MODE" -eq 0 ] && [ -z "$REMOTE" ]; then
  echo "ERROR [REMOTE_REQUIRED]: pass --remote <alias>, set PROOF_TREE_REMOTE, or explicitly pass --local" >&2
  exit 2
fi
REMOTE_ARGS=()
if [ "$LOCAL_MODE" -eq 0 ]; then
  REMOTE_ARGS=(--remote "$REMOTE")
fi

SHARED_DIR="$(cd "$(dirname "$SHARED_VERIFIER")" && pwd -P)"
CANONICAL_SH="$SHARED_DIR/verify-proof-tree.sh"
CANONICAL_PY="$SHARED_DIR/verify_proof_tree.py"

if [ ! -x "$CANONICAL_SH" ] || [ ! -f "$CANONICAL_PY" ]; then
  echo "ERROR [VERIFIER_MISSING]: canonical verifier pair not found or not executable in $SHARED_DIR" >&2
  exit 1
fi

# Independently verify canonical SHA-256 of the shared verifier pair before running any gate.
ACTUAL_SHA256="$(python3 - "$CANONICAL_SH" "$CANONICAL_PY" <<'PY'
import hashlib, pathlib, sys
sh, py = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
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
SHARED_VERIFIER="$CANONICAL_SH"

WORK_BASE="$(mktemp -d "${TMPDIR:-/tmp}/sanctuary-proof-tamper.XXXXXX")"
chmod 0700 "$WORK_BASE"
trap 'rm -rf "$WORK_BASE"' EXIT

# Snapshot live spec revisions + tracked file list once into reusable fixtures
# (single-pass rsync in clone_tracked avoids per-file fork churn).
LIVE_SPEC_REVS="$WORK_BASE/live-spec-revs.json"
TRACKED_FILES="$WORK_BASE/tracked-files.lst"
python3 - "$ROOT_DIR" "$LIVE_SPEC_REVS" "$TRACKED_FILES" << 'PYEOF'
import json, pathlib, subprocess, sys
root, out, flist = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
manifest = json.loads((root / "lean/proof-manifest.json").read_text())
live = {}
for key in sorted(manifest["specs"]):
    raw = subprocess.check_output(
        ["axiloom", "-format", "json", "q", f'detail(key="{key}")'],
        cwd=root, text=True,
    )
    node = json.loads(raw)["result"]["node"]
    live[key] = {
        "head_revision_id": node["head_revision_id"],
        "rule_ids": (node.get("props") or {}).get("rule_ids") or "",
    }
out.write_text(json.dumps(live, indent=2))

raw_files = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"])
paths = [p.decode("utf-8", "surrogateescape") for p in raw_files.split(b"\0") if p]
keep = [p for p in paths if (root / p).is_symlink() or (root / p).is_file()]
if (root / "lean/proof-attestation.json").is_file() and "lean/proof-attestation.json" not in keep:
    keep.append("lean/proof-attestation.json")
flist.write_bytes(b"\0".join(p.encode("utf-8", "surrogateescape") for p in keep) + (b"\0" if keep else b""))
PYEOF

# Materialize ONE symlink-preserving tracked baseline and clone per gate.
BASELINE_DIR="$WORK_BASE/baseline"
mkdir -p "$BASELINE_DIR"
chmod 0700 "$BASELINE_DIR"
rsync -a --from0 --files-from="$TRACKED_FILES" "$ROOT_DIR/" "$BASELINE_DIR/"
(
  cd "$BASELINE_DIR"
  git init -q
  git config user.email "tamper-test@example.invalid"
  git config user.name "Tamper Test"
  git add -A
)

clone_tracked() {
  local dst="$1"
  cp -R -p "$BASELINE_DIR" "$dst"
  chmod 0700 "$dst"
}

PASS=0
FAIL=0

expect_fail() {
  local name="$1"
  local expected_code="$2"
  local dir="$3"
  shift 3
  (cd "$dir" && git add -A)
  local log="$WORK_BASE/${name}.log"
  if "$SHARED_VERIFIER" --root "$dir" ${REMOTE_ARGS[@]+"${REMOTE_ARGS[@]}"} --strict-fspec --strict-shell-seam --spec-revs-file "$LIVE_SPEC_REVS" "$@" >"$log" 2>&1; then
    echo "FAIL [$name]: expected failure [$expected_code] but verifier exited 0!" >&2
    tail -n 20 "$log" >&2
    FAIL=$((FAIL + 1))
  elif grep -q "$expected_code" "$log"; then
    echo "PASS [$name]: caught [$expected_code]"
    PASS=$((PASS + 1))
  else
    echo "FAIL [$name]: failed without expected code [$expected_code]:" >&2
    tail -n 20 "$log" >&2
    FAIL=$((FAIL + 1))
  fi
}

echo "==> [0] Positive control: untampered repo passes with --compare-attestation"
if "$ROOT_DIR/scripts/verify-proof-tree.sh" ${REMOTE_ARGS[@]+"${REMOTE_ARGS[@]}"} --compare-attestation "$ROOT_DIR/lean/proof-attestation.json" >"$WORK_BASE/positive.log" 2>&1; then
  echo "PASS [positive_control]: untampered proof tree verified"
  PASS=$((PASS + 1))
else
  echo "FAIL [positive_control]: untampered proof tree failed!" >&2
  cat "$WORK_BASE/positive.log" >&2
  exit 1
fi

echo "==> [1/14] Tamper: SPEC_REV_DRIFT"
D="$WORK_BASE/t01"; clone_tracked "$D"
python3 -c 'import json,pathlib; p=pathlib.Path("'"$D"'/lean/proof-manifest.json"); m=json.loads(p.read_text()); m["specs"]["FSPEC-001"]="rev_stale000"; [x.update(spec_rev_id="rev_stale000") for x in m["proven"] if x["spec_key"]=="FSPEC-001"]; p.write_text(json.dumps(m,indent=2))'
expect_fail "t01_spec_rev_drift" "SPEC_REV_DRIFT" "$D" --skip-cargo-test

echo "==> [2/14] Tamper: MANIFEST_RULE_DRIFT (missing rule)"
D="$WORK_BASE/t02"; clone_tracked "$D"
python3 -c 'import json,pathlib; p=pathlib.Path("'"$D"'/lean/proof-manifest.json"); m=json.loads(p.read_text()); m["proven"]=[x for x in m["proven"] if x["rule_id"]!="HS-FCORE-039"]; p.write_text(json.dumps(m,indent=2))'
expect_fail "t02_missing_rule" "MANIFEST_RULE_DRIFT" "$D" --skip-cargo-test

echo "==> [3/14] Tamper: FSPEC_LOOPHOLE_REFUSED (conformance_only on FSPEC)"
D="$WORK_BASE/t03"; clone_tracked "$D"
python3 -c 'import json,pathlib; p=pathlib.Path("'"$D"'/lean/proof-manifest.json"); m=json.loads(p.read_text()); x=m["proven"].pop(); m["conformance_only"].append({"spec_key":x["spec_key"],"spec_rev_id":x["spec_rev_id"],"rule_id":x["rule_id"],"boundary_reason":"io","test_crate":"sanctuary-core-tests","test_symbol":"conf_006_lean_theorems_are_gated"}); p.write_text(json.dumps(m,indent=2))'
expect_fail "t03_fspec_loophole" "FSPEC_LOOPHOLE_REFUSED" "$D" --skip-cargo-test

echo "==> [4/14] Tamper: FSPEC_GAP_REFUSED (gap on FSPEC)"
D="$WORK_BASE/t04"; clone_tracked "$D"
python3 -c 'import json,pathlib; p=pathlib.Path("'"$D"'/lean/proof-manifest.json"); m=json.loads(p.read_text()); x=m["proven"].pop(); m["gap"].append({"spec_key":x["spec_key"],"spec_rev_id":x["spec_rev_id"],"rule_id":x["rule_id"]}); p.write_text(json.dumps(m,indent=2))'
expect_fail "t04_fspec_gap" "FSPEC_GAP_REFUSED" "$D" --skip-cargo-test

echo "==> [5/14] Tamper: MODEL_ONLY_UNMITIGATED (missing seam test)"
D="$WORK_BASE/t05"; clone_tracked "$D"
python3 -c 'import json,pathlib; p=pathlib.Path("'"$D"'/lean/proof-manifest.json"); m=json.loads(p.read_text()); [x.pop("seam_test_symbol",None) for x in m["proven"] if x["binding_kind"]=="model_only"]; p.write_text(json.dumps(m,indent=2))'
expect_fail "t05_model_only_unmitigated" "MODEL_ONLY_UNMITIGATED" "$D" --skip-cargo-test

echo "==> [6/14] Tamper: AENEAS_DRIFT (byte-mutated SanctuaryCore.lean)"
D="$WORK_BASE/t06"; clone_tracked "$D"
printf '\n-- tamper drift\n' >> "$D/lean/SanctuaryCore/SanctuaryCore.lean"
(cd "$D" && git add -A)
LOG_T06="$WORK_BASE/t06_aeneas_drift.log"
if "$SHARED_VERIFIER" --root "$D" ${REMOTE_ARGS[@]+"${REMOTE_ARGS[@]}"} --strict-fspec --strict-shell-seam --spec-revs-file "$LIVE_SPEC_REVS" --skip-cargo-test >"$LOG_T06" 2>&1; then
  echo "FAIL [t06_aeneas_drift]: expected AENEAS_DRIFT but exited 0!" >&2
  FAIL=$((FAIL + 1))
elif grep -q "AENEAS_DRIFT" "$LOG_T06" && grep -q "drifted from Charon+Aeneas" "$LOG_T06"; then
  echo "PASS [t06_aeneas_drift]: caught [AENEAS_DRIFT] (diff confirmed)"
  PASS=$((PASS + 1))
else
  echo "FAIL [t06_aeneas_drift]: failed without confirmed Charon+Aeneas diff:" >&2
  tail -n 20 "$LOG_T06" >&2
  FAIL=$((FAIL + 1))
fi

echo "==> [7/14] Tamper: PROOF_HYGIENE_FAILED (sorry injected into Proofs.lean)"
D="$WORK_BASE/t07"; clone_tracked "$D"
printf '\ntheorem tamper_sorry : True := by sorry\n' >> "$D/lean/SanctuaryCore/Proofs.lean"
expect_fail "t07_lean_sorry" "PROOF_HYGIENE_FAILED" "$D" --skip-cargo-test

echo "==> [8/14] Tamper: CHECK_AXIOMS_MISSING (theorem omitted from CheckAxioms.lean)"
D="$WORK_BASE/t08"; clone_tracked "$D"
python3 -c 'import pathlib; p=pathlib.Path("'"$D"'/lean/SanctuaryCore/CheckAxioms.lean"); p.write_text(p.read_text().replace("  , ``SanctuaryCore.Proofs.access_rank_total_order_soundness\n",""))'
expect_fail "t08_check_axioms_missing" "CHECK_AXIOMS_MISSING" "$D" --skip-cargo-test

echo "==> [9/14] Tamper: THEOREM_DEF_UNREFERENCED (theorem pointed at unrelated fn)"
D="$WORK_BASE/t09"; clone_tracked "$D"
python3 -c 'import json,pathlib; p=pathlib.Path("'"$D"'/lean/proof-manifest.json"); m=json.loads(p.read_text()); [x.update(lean_theorem="SanctuaryCore.Proofs.access_rank_total_order_soundness") for x in m["proven"] if x["rule_id"]=="HS-FCORE-039"]; p.write_text(json.dumps(m,indent=2))'
expect_fail "t09_theorem_def_unreferenced" "THEOREM_DEF_UNREFERENCED" "$D" --skip-cargo-test

echo "==> [10/14] Tamper: MODEL_ONLY_MISLABELED (model_only fn marked direct_call)"
D="$WORK_BASE/t10"; clone_tracked "$D"
python3 -c 'import json,pathlib; p=pathlib.Path("'"$D"'/lean/proof-manifest.json"); m=json.loads(p.read_text()); [x.update(binding_kind="direct_call") for x in m["proven"] if x["rule_id"]=="HS-FCORE-016"]; p.write_text(json.dumps(m,indent=2))'
expect_fail "t10_model_only_mislabeled" "MODEL_ONLY_MISLABELED" "$D" --skip-cargo-test

echo "==> [11/14] Tamper: SHELL_CRATE_UNAUDITED (prod crate omitted from shell_crates)"
D="$WORK_BASE/t11"; clone_tracked "$D"
python3 -c 'import json,pathlib; p=pathlib.Path("'"$D"'/lean/proof-manifest.json"); m=json.loads(p.read_text()); m["shell_crates"]=[c for c in m["shell_crates"] if c!="sanctuary-cli"]; p.write_text(json.dumps(m,indent=2))'
expect_fail "t11_shell_crate_unaudited" "SHELL_CRATE_UNAUDITED" "$D" --skip-cargo-test

echo "==> [12/14] Tamper: UNPROVEN_CORE_CALLER (prod crate calls unproven core fn)"
D="$WORK_BASE/t12"; clone_tracked "$D"
python3 -c 'import pathlib; p=pathlib.Path("'"$D"'/crates/sanctuary-wire/src/enums.rs"); p.write_text(p.read_text() + "\n#[allow(dead_code)] fn _tamper_unproven_call() -> u32 { sanctuary_core::hooks::saturating_increment(1) }\n")'
expect_fail "t12_unproven_core_caller" "UNPROVEN_CORE_CALLER" "$D" --skip-cargo-test

echo "==> [13/14] Tamper: CONFORMANCE_SYMBOL_MISSING (missing conformance test symbol)"
D="$WORK_BASE/t13"; clone_tracked "$D"
python3 -c 'import json,pathlib; p=pathlib.Path("'"$D"'/lean/proof-manifest.json"); m=json.loads(p.read_text()); m["conformance_only"][0]["test_symbol"]="nonexistent_tampered_test"; p.write_text(json.dumps(m,indent=2))'
expect_fail "t13_conformance_symbol_missing" "CONFORMANCE_SYMBOL_MISSING" "$D" --skip-cargo-test

echo "==> [14/14] Tamper: ATTESTATION_DRIFT (forged attestation leaf digest)"
D="$WORK_BASE/t14"; clone_tracked "$D"
BASE_T14="$WORK_BASE/t14-baseline.json"
"$SHARED_VERIFIER" --root "$D" ${REMOTE_ARGS[@]+"${REMOTE_ARGS[@]}"} --strict-fspec --strict-shell-seam --spec-revs-file "$LIVE_SPEC_REVS" --skip-cargo-test --write-attestation "$BASE_T14" >/dev/null
if ! "$SHARED_VERIFIER" --root "$D" ${REMOTE_ARGS[@]+"${REMOTE_ARGS[@]}"} --strict-fspec --strict-shell-seam --spec-revs-file "$LIVE_SPEC_REVS" --skip-cargo-test --compare-attestation "$BASE_T14" >/dev/null 2>&1; then
  echo "FAIL [t14_attestation_drift]: untampered same-mode comparison unexpectedly failed!" >&2
  FAIL=$((FAIL + 1))
else
  cp "$BASE_T14" "$D/lean/proof-attestation.json"
  python3 -c 'import hashlib,json,pathlib; p=pathlib.Path("'"$D"'/lean/proof-attestation.json"); a=json.loads(p.read_text()); a["leaves"]["rust_core_files_sha256"]="0"*64; a["proof_tree_sha256"]=hashlib.sha256(json.dumps(a["leaves"],sort_keys=True,separators=(",",":")).encode()).hexdigest(); p.write_text(json.dumps(a,indent=2))'
  expect_fail "t14_attestation_drift" "ATTESTATION_DRIFT" "$D" --skip-cargo-test --compare-attestation "$D/lean/proof-attestation.json"
fi

echo "SUMMARY: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
