GO ?= go
RUST_TEST ?= rust-test
RUST_TEST_REMOTE ?=
PROOF_TREE_REMOTE ?= $(RUST_TEST_REMOTE)

.PHONY: build vet test race spec-sync rust-lint rust-test rust-prop rust-security rust-proof rust-verify verify-proof-tree test-proof-tree

define require_remote
	@if [ -z "$(1)" ]; then \
		echo "ERROR: set RUST_TEST_REMOTE or PROOF_TREE_REMOTE to your bound build host alias" >&2; \
		exit 2; \
	fi
endef

build:
	$(GO) build -trimpath -o bin/haligward-sanctuary ./cmd/haligward-sanctuary

vet:
	$(GO) vet ./...

test:
	$(GO) test -count=1 ./...

race:
	$(GO) test -race -count=1 ./...

spec-sync:
	axiloom spec sync --commit

rust-lint:
	$(call require_remote,$(RUST_TEST_REMOTE))
	$(RUST_TEST) --remote $(RUST_TEST_REMOTE) lint

rust-test:
	$(call require_remote,$(RUST_TEST_REMOTE))
	$(RUST_TEST) --remote $(RUST_TEST_REMOTE) test

rust-prop:
	$(call require_remote,$(RUST_TEST_REMOTE))
	$(RUST_TEST) --remote $(RUST_TEST_REMOTE) prop

rust-security:
	$(call require_remote,$(RUST_TEST_REMOTE))
	$(RUST_TEST) --remote $(RUST_TEST_REMOTE) security

rust-proof:
	$(call require_remote,$(RUST_TEST_REMOTE))
	$(RUST_TEST) --remote $(RUST_TEST_REMOTE) proof

rust-verify: rust-lint rust-test rust-prop rust-security rust-proof verify-proof-tree

verify-proof-tree:
	$(call require_remote,$(PROOF_TREE_REMOTE))
	./scripts/verify-proof-tree.sh --remote $(PROOF_TREE_REMOTE) --compare-attestation lean/proof-attestation.json

test-proof-tree:
	$(call require_remote,$(PROOF_TREE_REMOTE))
	./scripts/test-verify-proof-tree.sh --remote $(PROOF_TREE_REMOTE)
