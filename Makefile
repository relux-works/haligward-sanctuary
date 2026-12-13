CARGO ?= cargo
GO ?= go
RUST_TEST ?= rust-test
RUST_TEST_REMOTE ?=
PROOF_TREE_REMOTE ?= $(RUST_TEST_REMOTE)
RUST_TEST_REV ?=
PROOF_TREE_REV ?=
APPROVED_RUST_TEST_SHA256 ?= fac3b1540b4358ec53bf70e05c3ce2c7fdc482a16c185afe51ac7963dcd4d6d7
RUST_TEST_WORKER_SHA ?=
RUST_TEST_TIMEOUT ?= 300
PROOF_TREE_TIMEOUT ?= 600
ALLOW_LOCAL_BUILD ?= 0
STAGED_OUT ?= $(HOME)/.local/bin/haligward-sanctuary.staged

.PHONY: build stage-release build-go-legacy vet-go-legacy test-go-legacy race-go-legacy spec-sync rust-lint rust-test rust-prop rust-security rust-proof rust-verify verify-proof-tree

define require_remote
	@if [ -z "$(strip $(1))" ]; then \
		echo "ERROR: set RUST_TEST_REMOTE or PROOF_TREE_REMOTE to your bound build host alias" >&2; \
		exit 2; \
	fi
endef

# Independently enforce the approved rust-test 0.2.4 SHA-256 against the
# executing controller binary (never let an unpinned binary self-attest or let
# a conflicting worker override bypass APPROVED_RUST_TEST_SHA256).
define resolve_worker
set -eu; \
APPROVED_SHA="$(strip $(APPROVED_RUST_TEST_SHA256))"; \
case "$$APPROVED_SHA" in *[!0-9A-Fa-f]*) echo "ERROR: invalid approved worker SHA-256" >&2; exit 2;; esac; \
test "$$(printf %s "$$APPROVED_SHA" | wc -c)" -eq 64 || { echo "ERROR: approved worker SHA-256 must be 64 hex chars" >&2; exit 2; }; \
OVERRIDE_SHA="$(strip $(RUST_TEST_WORKER_SHA))"; \
if [ -n "$$OVERRIDE_SHA" ] && [ "$$OVERRIDE_SHA" != "$$APPROVED_SHA" ]; then \
	echo "ERROR: RUST_TEST_WORKER_SHA ($$OVERRIDE_SHA) conflicts with APPROVED_RUST_TEST_SHA256 ($$APPROVED_SHA)" >&2; \
	exit 2; \
fi; \
WORKER_SHA="$$APPROVED_SHA"; \
INSTALLED_SHA="$$($(RUST_TEST) proof-tree --print-verifier-sha256)"; \
if [ "$$INSTALLED_SHA" != "$$APPROVED_SHA" ]; then \
	echo "ERROR: installed rust-test SHA-256 ($$INSTALLED_SHA) != approved pin ($$APPROVED_SHA)" >&2; \
	exit 2; \
fi; \
case "$(strip $(RUST_TEST_TIMEOUT))" in ''|*[!0-9]*) echo "ERROR: RUST_TEST_TIMEOUT must be an integer <= 300" >&2; exit 2;; esac; \
test "$(strip $(RUST_TEST_TIMEOUT))" -gt 0 && test "$(strip $(RUST_TEST_TIMEOUT))" -le 300 || { echo "ERROR: RUST_TEST_TIMEOUT ($(RUST_TEST_TIMEOUT)) exceeds 300s fail-fast ceiling" >&2; exit 2; }
endef

# Unconditionally require a committed schema v3 attestation (`source_rev`),
# reject any conflicting PROOF_TREE_REV, and verify Commit B's single-parent
# attestation-only delta (allowing only `.spec/` spec-sync commits after B).
define resolve_release_rev
$(RUST_TEST) proof-tree --validate-attestation-stdin < lean/proof-attestation.json; \
git ls-files --error-unmatch lean/proof-attestation.json >/dev/null; \
git diff --quiet -- lean/proof-attestation.json || { echo "ERROR: uncommitted working-tree changes in lean/proof-attestation.json" >&2; exit 2; }; \
git diff --cached --quiet -- lean/proof-attestation.json || { echo "ERROR: staged uncommitted changes in lean/proof-attestation.json" >&2; exit 2; }; \
ATTESTED_REV="$$(python3 -c 'import json, re, sys; d = json.load(sys.stdin); sv = d.get("schema_version"); sr = d.get("source_rev", ""); sys.exit("ERROR: lean/proof-attestation.json must be schema_version 3 with 40-hex source_rev") if sv != 3 or not isinstance(sr, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", sr) else print(sr)' < lean/proof-attestation.json)"; \
ATTESTED_REV="$$(git rev-parse --verify "$${ATTESTED_REV}^{commit}")"; \
REQ_REV="$(strip $(PROOF_TREE_REV))"; \
if [ -n "$$REQ_REV" ]; then \
	REQ_REV="$$(git rev-parse --verify "$${REQ_REV}^{commit}")"; \
	if [ "$$REQ_REV" != "$$ATTESTED_REV" ]; then \
		echo "ERROR: PROOF_TREE_REV ($$REQ_REV) != attested source_rev ($$ATTESTED_REV)" >&2; \
		exit 2; \
	fi; \
fi; \
REV="$$ATTESTED_REV"; \
HEAD_OID="$$(git rev-parse --verify HEAD^{commit})"; \
COMMIT_B="$$(git log -n 1 --format=%H -- lean/proof-attestation.json)"; \
test -n "$$COMMIT_B" || { echo "ERROR: lean/proof-attestation.json has no committed history" >&2; exit 2; }; \
PARENTS="$$(git rev-list --parents -n 1 "$$COMMIT_B")"; \
if [ "$$PARENTS" != "$$COMMIT_B $$REV" ]; then \
	echo "ERROR: Commit B ($$COMMIT_B) must be a single-parent child of attested source_rev ($$REV), got: $$PARENTS" >&2; \
	exit 2; \
fi; \
DELTA="$$(git diff --no-renames --name-only "$$REV".."$$COMMIT_B")"; \
if [ "$$DELTA" != "lean/proof-attestation.json" ]; then \
	echo "ERROR: Commit B delta must be strictly lean/proof-attestation.json (got: $$DELTA)" >&2; \
	exit 2; \
fi; \
if [ "$$HEAD_OID" != "$$COMMIT_B" ]; then \
	POST_B="$$(git log --no-renames --name-only --pretty=format: "$$COMMIT_B".."$$HEAD_OID")"; \
	NON_SPEC="$$(printf '%s\n' "$$POST_B" | awk 'NF && $$0 !~ /^\.spec\// { print }')"; \
	if [ -n "$$NON_SPEC" ]; then \
		echo "ERROR: commits after Commit B ($$COMMIT_B..$$HEAD_OID) modify non-.spec files: $$NON_SPEC" >&2; \
		exit 2; \
	fi; \
fi; \
case "$(strip $(PROOF_TREE_TIMEOUT))" in ''|*[!0-9]*) echo "ERROR: PROOF_TREE_TIMEOUT must be an integer <= 600" >&2; exit 2;; esac; \
test "$(strip $(PROOF_TREE_TIMEOUT))" -gt 0 && test "$(strip $(PROOF_TREE_TIMEOUT))" -le 600 || { echo "ERROR: PROOF_TREE_TIMEOUT ($(PROOF_TREE_TIMEOUT)) exceeds 600s proof-tree ceiling" >&2; exit 2; }
endef

# Authoritative production binary (`PRINC-002`): Rust `crates/` workspace.
# Honors `RUST_TEST_REMOTE=<alias>` by offloading tracked-only builds remotely;
# local execution on the build host itself requires explicit `ALLOW_LOCAL_BUILD=1`.
build:
ifneq ($(strip $(RUST_TEST_REMOTE)),)
	@if [ -n "$(strip $(RUST_TEST_REV))" ]; then \
		./scripts/remote-build.sh --remote "$(RUST_TEST_REMOTE)" --rev "$(RUST_TEST_REV)" --out bin/haligward-sanctuary; \
	else \
		./scripts/remote-build.sh --remote "$(RUST_TEST_REMOTE)" --out bin/haligward-sanctuary; \
	fi
else ifeq ($(ALLOW_LOCAL_BUILD),1)
	$(CARGO) build --locked --release --bin haligward-sanctuary
else
	@echo "ERROR: set RUST_TEST_REMOTE=<build-host-alias> to offload release build, or ALLOW_LOCAL_BUILD=1 on the build host itself" >&2
	@exit 2
endif

# Stage strictly from the attested immutable Commit A (`HS-RSHELL-010`) after
# live attestation comparison, carrying an invocation-private output path from
# remote build through codesigning and atomic staging.
stage-release:
	$(call require_remote,$(RUST_TEST_REMOTE))
	$(call require_remote,$(PROOF_TREE_REMOTE))
	@$(resolve_worker); \
	$(resolve_release_rev); \
	$(RUST_TEST) --project . --remote "$(PROOF_TREE_REMOTE)" --rev "$$REV" \
		--worker-sha256 "$$WORKER_SHA" --timeout "$(PROOF_TREE_TIMEOUT)" --format compact \
		proof-tree --strict-fspec --strict-shell-seam --compare-attestation lean/proof-attestation.json; \
	STAGE_DIR="$$(mktemp -d "$${TMPDIR:-/tmp}/sanctuary-stage.XXXXXX")"; \
	chmod 0700 "$$STAGE_DIR"; \
	trap 'rm -rf -- "$$STAGE_DIR"' EXIT HUP INT TERM; \
	./scripts/remote-build.sh --remote "$(RUST_TEST_REMOTE)" --rev "$$REV" --out "$$STAGE_DIR/haligward-sanctuary"; \
	./scripts/stage-release.sh --release-bin "$$STAGE_DIR/haligward-sanctuary" --out "$(STAGED_OUT)"

# Retired legacy Go targets (retained strictly for historical interop checks).
build-go-legacy:
	$(GO) build -trimpath -o bin/haligward-sanctuary ./cmd/haligward-sanctuary

vet-go-legacy:
	$(GO) vet ./...

test-go-legacy:
	$(GO) test -count=1 ./...

race-go-legacy:
	$(GO) test -race -count=1 ./...

spec-sync:
	axiloom spec sync --commit

rust-lint rust-test rust-prop rust-security rust-proof:
	$(call require_remote,$(RUST_TEST_REMOTE))
	@$(resolve_worker); \
	if [ -n "$(strip $(RUST_TEST_REV))" ]; then \
		$(RUST_TEST) --project . --remote "$(RUST_TEST_REMOTE)" --rev "$(RUST_TEST_REV)" \
			--timeout "$(RUST_TEST_TIMEOUT)" --worker-sha256 "$$WORKER_SHA" --format compact $(patsubst rust-%,%,$@); \
	else \
		$(RUST_TEST) --project . --remote "$(RUST_TEST_REMOTE)" \
			--timeout "$(RUST_TEST_TIMEOUT)" --worker-sha256 "$$WORKER_SHA" --format compact $(patsubst rust-%,%,$@); \
	fi

# Run all 6 verification lanes against the exact same attested immutable Commit A.
rust-verify:
	$(call require_remote,$(RUST_TEST_REMOTE))
	@$(resolve_worker); \
	$(resolve_release_rev); \
	for lane in lint test prop security proof; do \
		$(RUST_TEST) --project . --remote "$(RUST_TEST_REMOTE)" --rev "$$REV" \
			--timeout "$(RUST_TEST_TIMEOUT)" --worker-sha256 "$$WORKER_SHA" --format compact "$$lane"; \
	done; \
	$(RUST_TEST) --project . --remote "$(PROOF_TREE_REMOTE)" --rev "$$REV" \
		--worker-sha256 "$$WORKER_SHA" --timeout "$(PROOF_TREE_TIMEOUT)" --format compact \
		proof-tree --strict-fspec --strict-shell-seam --compare-attestation lean/proof-attestation.json

verify-proof-tree:
	$(call require_remote,$(PROOF_TREE_REMOTE))
	@$(resolve_worker); \
	$(resolve_release_rev); \
	$(RUST_TEST) --project . --remote "$(PROOF_TREE_REMOTE)" --rev "$$REV" \
		--worker-sha256 "$$WORKER_SHA" --timeout "$(PROOF_TREE_TIMEOUT)" --format compact \
		proof-tree --strict-fspec --strict-shell-seam --compare-attestation lean/proof-attestation.json
