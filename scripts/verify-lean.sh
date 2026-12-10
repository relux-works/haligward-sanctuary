#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TOOLCHAIN_AENEAS="${AENEAS_HOME:-$HOME/work/toolchains/aeneas}"
TOOLCHAIN_CHARON="${CHARON_HOME:-$HOME/work/toolchains/charon}"
LAKE_CACHE="${SANCTUARY_LAKE_CACHE:-}"
if [ -z "$LAKE_CACHE" ]; then
  for cand in "$HOME/.cache/rust-test/lake/"*/packages; do
    if [ -d "$cand/aeneas" ]; then
      LAKE_CACHE="$cand"
      break
    fi
  done
fi

for d in "$HOME/.cargo/bin" "$HOME/.elan/bin" "$TOOLCHAIN_CHARON" "$HOME/work/toolchains/bin" "$TOOLCHAIN_AENEAS"; do
  if [ -d "$d" ]; then
    PATH="$d:$PATH"
  fi
done
export PATH

echo "==> [1/4] Extracting crates/sanctuary-core to LLBC via Charon (--no-default-features)"
(
  cd "$ROOT_DIR/crates/sanctuary-core"
  RUSTUP_TOOLCHAIN=nightly-2026-11-25 charon cargo --preset=aeneas --dest-file "$ROOT_DIR/lean/sanctuary_core.llbc" -- --no-default-features
)

echo "==> [2/4] Translating LLBC to Lean 4 via Aeneas"
mkdir -p "$ROOT_DIR/lean/SanctuaryCore"
aeneas -backend lean -dest "$ROOT_DIR/lean/SanctuaryCore" "$ROOT_DIR/lean/sanctuary_core.llbc"

echo "==> [3/4] Checking Lean 4 proof hygiene (0 sorry / 0 admit / 0 custom axiom / 0 noncomputable / 0 bv_decide / 0 native_decide)"
python3 - "$ROOT_DIR/lean/SanctuaryCore.lean" "$ROOT_DIR/lean/SanctuaryCore" <<'PY'
import pathlib, re, sys
pat = re.compile(r"\b(sorry|admit|bv_decide|native_decide)\b|^[ \t]*(noncomputable|axiom|opaque|unsafe|extern|implemented_by)\b", re.M)
def strip_comments(src: str) -> str:
    out, i, n, d = [], 0, len(src), 0
    while i < n:
        if d == 0 and src[i:i+2] == "--":
            while i < n and src[i] != "\n":
                i += 1
        elif src[i:i+2] == "/-":
            d += 1; i += 2
        elif d > 0 and src[i:i+2] == "-/":
            d -= 1; i += 2
        elif d == 0:
            out.append(src[i]); i += 1
        else:
            if src[i] == "\n":
                out.append("\n")
            i += 1
    return "".join(out)
files = [pathlib.Path(sys.argv[1]), *sorted(pathlib.Path(sys.argv[2]).glob("*.lean"))]
for f in files:
    if f.is_file():
        m = pat.search(strip_comments(f.read_text()))
        if m:
            sys.stderr.write(f"ERROR: Forbidden Lean construct {m.group(0)!r} in {f}\n")
            sys.exit(1)
PY
if grep -rnE 'const[[:space:]].*=.*<<' "$ROOT_DIR/crates/sanctuary-core/src/" --include='*.rs'; then
  echo "ERROR: Shift constant detected in sanctuary-core (use precomputed hex literals per LRL-03)!" >&2
  exit 1
fi

echo "==> [4/4] Verifying all 20 Lean 4 safety theorems & CheckAxioms gate via lake build"
(
  cd "$ROOT_DIR/lean"
  if [ ! -e ".lake/packages" ] && [ -n "$LAKE_CACHE" ] && [ -d "$LAKE_CACHE" ]; then
    mkdir -p .lake
    ln -s "$LAKE_CACHE" .lake/packages
  elif [ ! -d ".lake/packages/aeneas" ]; then
    lake update
  fi
  if [ -d "$TOOLCHAIN_AENEAS/backends/lean/.lake/build" ] && [ ! -f ".lake/packages/aeneas/backends/lean/.lake/build/lib/lean/Aeneas.olean" ]; then
    mkdir -p ".lake/packages/aeneas/backends/lean/.lake"
    cp -R "$TOOLCHAIN_AENEAS/backends/lean/.lake/build" ".lake/packages/aeneas/backends/lean/.lake/"
  fi
  lake build
)
echo "OK: sanctuary-core extracted and all 20 safety theorems verified in Lean 4 (0 sorry, standard axioms only)!"
