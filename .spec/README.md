# Haligward Sanctuary — Specification Snapshot (`.spec/`)

> Generated directly from published Axiloom `knowledge` nodes (`accepted`, `superseded`, `deprecated`, `retired`). Do not hand-edit; refresh via `axiloom spec sync --commit`.

- **Project:** `Haligward Sanctuary` (`proj_pg3qxlk52nvedglyx4mlqix3di`)
- **Board Sequence (`board_seq`):** `919`
- **Published Nodes:** `23` (`23` epistemic edges)
- **Artifacts:** [SPEC-COMPILED.md](./SPEC-COMPILED.md) · [spec-graph.json](./spec-graph.json) · `./specs/<KEY>.md`

## Table of Contents & Status

| Key | Type | State | Support | Rev | Title |
|---|---|---|---|---|---|
| [AXIOM-001](./specs/AXIOM-001.md) | `axiom` | `accepted` | `supported` | r3 (`rev_vznovwnt3eaiqbqotbc7ymx7ei`) | AXIOM-001: Independent Session Host and Runner Process Boundary |
| [SPEC-001](./specs/SPEC-001.md) | `spec` | `accepted` | `supported` | r5 (`rev_xjk34u2rkqowzgeguhr5akezoq`) | SPEC-001: Independent Host-Runner Core, Crash-Durable State Journal & Debug-Attach Contract |
| [SPEC-003](./specs/SPEC-003.md) | `spec` | `accepted` | `supported` | r13 (`rev_eoqqrggnmy2yu2wps5bogepwem`) | SPEC-003: Quiescence-Aware GoalChains, Hot-Reloadable Auto-Unstuck, Reminders, Dual-Mode Switch, Freeze/Unfreeze & 3-Mode Access Control |
| [SPEC-004](./specs/SPEC-004.md) | `spec` | `accepted` | `supported` | r9 (`rev_nzf5yqnitr6kyhuifsxz4jhwrm`) | SPEC-004: Supervisor Escalation Subscriptions (WakeHooks), Modal Dialog Scanning & Refusal Auto-Reframe |
| [SPEC-005](./specs/SPEC-005.md) | `spec` | `accepted` | `supported` | r3 (`rev_s5ubnqrbfmabk3kqvp4i2hpjoi`) | SPEC-005: Two-Tier Interactive Notice Delivery (Out-of-Band Wait + Atomic Tmux Paste-Buffer), Urgent Preemption, and Large-Payload Framing |
| [SPEC-006](./specs/SPEC-006.md) | `spec` | `accepted` | `supported` | r4 (`rev_lnt2y6h24sqkbtprwx5tcepdmu`) | SPEC-006: Interactive Terminal Backend Abstraction (Native PTY Multiplexer vs Tmux), Streaming Attach/Resize/Detach, and Feature Toggle |
| [SPEC-007](./specs/SPEC-007.md) | `spec` | `accepted` | `supported` | r2 (`rev_4aqw3fdh4kuglpz4cwnwi2mgmm`) | SPEC-007: Post-Reboot WakeHook Resilience (Bounded Backoff Retry) and Sanctuary Doctor (HS-RES-001..005) |
| [SPEC-008](./specs/SPEC-008.md) | `spec` | `accepted` | `supported` | r3 (`rev_mwm5a7cucbph7mlhwohrn34r2y`) | SPEC-008: Cross-UID 0660 Group Socket ACL, Kernel LOCAL_PEERCRED Verification & MaxRecords Applied-Record Compaction |
| [SPEC-009](./specs/SPEC-009.md) | `spec` | `accepted` | `supported` | r7 (`rev_dlcl5p5py3vememmikea44zhdi`) | SPEC-009: SessionHost CLI & UDS Wire Contract and Abstract RuntimeProvider Consumer Boundary |
| [SPEC-010](./specs/SPEC-010.md) | `spec` | `accepted` | `supported` | r4 (`rev_rya7embbzcpvebrosgsd62d74i`) | SPEC-010: Verified Sanctuary Protocol Core (Rust Edition 2024 `#![no_std]` + Lean 4.36.0 Formal Proofs) |
| [SPEC-011](./specs/SPEC-011.md) | `spec` | `accepted` | `supported` | r8 (`rev_ypjsmef2by7sm2chtjabsaieq4`) | SPEC-011: Thin Rust Shell (`sanctuary-{wire,store,transport,cli,conformance}`), Wire Parity, Zero FD-Leak `--detach` & Delivery-Liveness Safety |
| [SPEC-012](./specs/SPEC-012.md) | `spec` | `accepted` | `supported` | r2 (`rev_tvith45aqmfpbexmd3syasa4cy`) | SPEC-012: Bidirectional OSC 7501 Program Status Protocol (Parser, Streaming FSM, Inbound PTY Ingestion & Outbound Attach Badges) |
| [REG-001](./specs/REG-001.md) | `registry` | `accepted` | `supported` | r7 (`rev_3mbqelozapyfkxxcu3tmgbbi74`) | REG-001: Haligward Sanctuary Closed FSM, UDS Operation & Refusal Code Registry |
| [CONF-001](./specs/CONF-001.md) | `conformance` | `accepted` | `supported` | r4 (`rev_2oegcqq33d6bgkmjpeg37a23sm`) | CONF-001: SPEC-005 Two-Tier Delivery, Preemption, Large-Payload Framing & WakeHook Conformance Suite |
| [CONF-002](./specs/CONF-002.md) | `conformance` | `accepted` | `supported` | r5 (`rev_djoklvm4m6etseylx2slnloju4`) | CONF-002: SPEC-006 InteractiveBackend, Native PTY Multiplexer, Streaming Attach & Feature Toggle Conformance Suite |
| [CONF-003](./specs/CONF-003.md) | `conformance` | `accepted` | `supported` | r6 (`rev_ffifpwatdb7j3sxvf3wyws27ni`) | CONF-003: Host-Runner Core, Debug-Attach, Supervision, Unstuck & WakeHook Conformance Suite (SPEC-001, SPEC-003, SPEC-004) |
| [CONF-004](./specs/CONF-004.md) | `conformance` | `accepted` | `supported` | r5 (`rev_bbxsrzjif4a3elh6xhm77kt3me`) | CONF-004: Cross-UID 0660 Socket ACL, LOCAL_PEERCRED & MaxRecords Compaction Conformance Suite (SPEC-008) |
| [CONF-005](./specs/CONF-005.md) | `conformance` | `accepted` | `supported` | r5 (`rev_lns53qkrcra3mieztblwdgjlsa`) | CONF-005: SessionHost CLI/UDS Wire Contract & Abstract RuntimeProvider Replaceability Suite (SPEC-009) |
| [CONF-006](./specs/CONF-006.md) | `conformance` | `accepted` | `supported` | r7 (`rev_cl26hsgkseawz3z5if26nevtaq`) | CONF-006: Verified Sanctuary Core FSM & Lean 4.36.0 Kernel Axiom Conformance Suite (SPEC-010) |
| [CONF-007](./specs/CONF-007.md) | `conformance` | `accepted` | `supported` | r7 (`rev_hqnfrgxvxwlydsppk7c6b34vgy`) | CONF-007: Thin Rust Shell, Atomic Persistence, UDS/TLS 1.3 Wire Parity, Zero FD-Leak `--detach` & Bidirectional Go<->Rust Interop Suite (SPEC-011) |
| [CONF-008](./specs/CONF-008.md) | `conformance` | `accepted` | `supported` | r3 (`rev_om5xq5k532dpxip7sqwpfsm77u`) | CONF-008: Bidirectional OSC 7501 Program Status Protocol Conformance Vector Suite (SPEC-012) |
| [FSPEC-001](./specs/FSPEC-001.md) | `fspec` | `accepted` | `supported` | r9 (`rev_pdd4opqipyni46fump4bvcybqq`) | FSPEC-001: Formally Verified Sanctuary Pure Protocol Core (crates/sanctuary-core) |
| [PROOF-001](./specs/PROOF-001.md) | `proof` | `accepted` | `supported` | r5 (`rev_ekvu2f5kji74mqerjw6df3l4t4`) | PROOF-001: Lean 4.36.0 Formal Proof Suite for `sanctuary-core` (`FSPEC-001`) |
