#!/usr/bin/env bash
set -euo pipefail

# Tracked-only offloaded release builder for `Makefile` (`make RUST_TEST_REMOTE=<alias> build`).
# Stage a committed archive or the tracked working files in a private directory.

REMOTE=""
REV=""
OUT_BIN="bin/haligward-sanctuary"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --remote)
      REMOTE="${2:-}"
      shift 2
      ;;
    --rev)
      REV="${2:-}"
      if [[ ! "$REV" =~ ^[0-9a-fA-F]{40}$ ]]; then
        echo "ERROR: --rev requires a full commit SHA" >&2
        exit 2
      fi
      shift 2
      ;;
    --out)
      OUT_BIN="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "usage: $0 --remote <build-host-alias> [--rev <full-sha>] [--out bin/haligward-sanctuary]"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$REMOTE" ]; then
  echo "ERROR: --remote <build-host-alias> is required" >&2
  exit 2
fi

ROOT="$(git rev-parse --show-toplevel)"
COMMON="$(cd "$ROOT" && git rev-parse --path-format=absolute --git-common-dir)"
BASE="$(basename "$COMMON")"
if [ "$BASE" = ".git" ]; then
  REPO="$(basename "$(dirname "$COMMON")")"
else
  REPO="${BASE%.git}"
fi

TMP_LOCAL="$(mktemp -d "${TMPDIR:-/tmp}/sanctuary-remote-build.XXXXXX")"
chmod 0700 "$TMP_LOCAL"
REMOTE_PARENT=""
cleanup() {
  rm -rf -- "$TMP_LOCAL"
  if [ -n "$REMOTE_PARENT" ]; then
    ssh "$REMOTE" "rm -rf -- '$REMOTE_PARENT'" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT HUP INT TERM

FILE_LIST="$TMP_LOCAL/files.lst"
if [ -n "$REV" ]; then
  REV="$(git -C "$ROOT" rev-parse --verify "$REV^{commit}")"
  git -C "$ROOT" archive --format=tar "$REV" > "$TMP_LOCAL/source.tar"
else
  # The index also lists unstaged deletions. Skip those without adding
  # untracked neighbours or traversing submodule worktrees.
  git -C "$ROOT" ls-files -z --cached |
    while IFS= read -r -d '' file; do
      if [ -f "$ROOT/$file" ] || [ -L "$ROOT/$file" ]; then
        printf '%s\0' "$file"
      fi
    done > "$FILE_LIST"
fi

REMOTE_PARENT="$(ssh "$REMOTE" 'd=$(mktemp -d /tmp/sanctuary-build.XXXXXX) && chmod 0700 "$d" && printf "%s" "$d"')"
case "$REMOTE_PARENT" in
  /tmp/sanctuary-build.*|/private/tmp/sanctuary-build.*) ;;
  *)
    echo "ERROR: unexpected remote staging directory: $REMOTE_PARENT" >&2
    exit 1
    ;;
esac

REMOTE_STAGE="$REMOTE_PARENT/$REPO"
REMOTE_ARTIFACT="$REMOTE_PARENT/haligward-sanctuary.out"
ssh "$REMOTE" "mkdir -p '$REMOTE_STAGE'"
if [ -n "$REV" ]; then
  ssh "$REMOTE" "tar -xf - -C '$REMOTE_STAGE'" < "$TMP_LOCAL/source.tar"
else
  rsync -az --from0 --files-from="$FILE_LIST" "$ROOT/" "$REMOTE:$REMOTE_STAGE/"
fi

# Serialize access to the shared remote Cargo target directory with an exclusive
# kernel flock held through copying the produced binary into our invocation-private
# `$REMOTE_ARTIFACT`, so concurrent builds of different commits can never swap artifacts.
ssh "$REMOTE" "export PATH=\"\$HOME/.cargo/bin:/opt/homebrew/opt/rustup/bin:\$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin\" CARGO_TARGET_DIR=\"\$HOME/.cache/rust-test/target/$REPO\"; python3 - \"\$CARGO_TARGET_DIR\" '$REMOTE_STAGE' '$REMOTE_ARTIFACT' <<'PY'
import fcntl, os, shutil, subprocess, sys
target_dir, stage_dir, out_artifact = sys.argv[1:4]
os.makedirs(target_dir, mode=0o700, exist_ok=True)
lock_path = target_dir + '.build.lock'
with open(lock_path, 'w') as lf:
    fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
    subprocess.run(
        ['cargo', 'build', '--locked', '--release', '--bin', 'haligward-sanctuary'],
        cwd=stage_dir,
        check=True,
    )
    built = os.path.join(target_dir, 'release', 'haligward-sanctuary')
    shutil.copy2(built, out_artifact)
PY"

mkdir -p "$(dirname "$OUT_BIN")"
TMP_OUT="${OUT_BIN}.tmp.$$"
scp -q "$REMOTE:$REMOTE_ARTIFACT" "$TMP_OUT"
chmod 0755 "$TMP_OUT"
mv -f "$TMP_OUT" "$OUT_BIN"
echo "BUILT_REMOTE_BINARY=$OUT_BIN"
