#!/usr/bin/env bash
set -euo pipefail

# Stages a verified release `haligward-sanctuary` binary to a dedicated staging
# destination with ad-hoc codesigning (macOS) and an atomic `.sha256` receipt,
# refusing fail-closed if the destination collides with the live operator path.

RELEASE_BIN=""
OUT_PATH=""
LIVE_BIN="${HOME}/.local/bin/haligward-sanctuary"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release-bin)
      RELEASE_BIN="${2:-}"
      shift 2
      ;;
    --out)
      OUT_PATH="${2:-}"
      shift 2
      ;;
    --live-bin)
      LIVE_BIN="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "usage: $0 --release-bin <path> --out <staged-path> [--live-bin <live-path>]"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$RELEASE_BIN" ] || [ -z "$OUT_PATH" ]; then
  echo "ERROR: --release-bin and --out are required" >&2
  exit 2
fi

if [ ! -f "$RELEASE_BIN" ] || [ ! -x "$RELEASE_BIN" ]; then
  echo "ERROR: release binary missing or not executable: $RELEASE_BIN" >&2
  exit 2
fi

OUT_DIR="$(dirname "$OUT_PATH")"
mkdir -p "$OUT_DIR"

python3 - "$OUT_PATH" "$LIVE_BIN" <<'PY'
import os, pathlib, sys
out_p = pathlib.Path(sys.argv[1])
live_p = pathlib.Path(sys.argv[2])
out_real = out_p.parent.resolve() / out_p.name
live_real = live_p.parent.resolve() / live_p.name if live_p.parent.exists() else live_p
if out_real == live_real:
    sys.stderr.write(f"ERROR: staging destination must not overwrite live binary: {live_real}\n")
    sys.exit(2)
if out_p.exists() and live_p.exists():
    if os.path.samefile(out_p, live_p):
        sys.stderr.write(f"ERROR: staging destination resolves to live binary inode: {live_p}\n")
        sys.exit(2)
PY

FILE_DESC="$(file "$RELEASE_BIN")"
case "$(uname -s):$(uname -m)" in
  Darwin:arm64)
    case "$FILE_DESC" in
      *"Mach-O 64-bit executable arm64"*) ;;
      *)
        echo "ERROR: expected Mach-O 64-bit executable arm64, got: $FILE_DESC" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    case "$FILE_DESC" in
      *"64-bit"*"executable"*) ;;
      *)
        echo "ERROR: expected 64-bit executable, got: $FILE_DESC" >&2
        exit 1
        ;;
    esac
    ;;
esac

TMP_BIN="${OUT_PATH}.tmp.$$"
TMP_SHA="${OUT_PATH}.sha256.tmp.$$"
cleanup() {
  rm -f -- "$TMP_BIN" "$TMP_SHA"
}
trap cleanup EXIT HUP INT TERM

cp -p "$RELEASE_BIN" "$TMP_BIN"
chmod 0755 "$TMP_BIN"

if [ "$(uname -s)" = "Darwin" ]; then
  codesign -s - --force "$TMP_BIN" >/dev/null 2>&1
  codesign --verify --verbose=2 "$TMP_BIN" >/dev/null 2>&1
fi

SHA="$(shasum -a 256 "$TMP_BIN" | awk '{print $1}')"
printf '%s  %s\n' "$SHA" "$(basename "$OUT_PATH")" > "$TMP_SHA"
chmod 0644 "$TMP_SHA"

mv -f "$TMP_BIN" "$OUT_PATH"
mv -f "$TMP_SHA" "${OUT_PATH}.sha256"

echo "STAGED_BIN=$OUT_PATH"
echo "STAGED_SHA256=$SHA"
echo "STAGED_RECEIPT=${OUT_PATH}.sha256"
