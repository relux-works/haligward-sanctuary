<!-- axiloom-spec-sync: key=PROOF-001 type=proof state=accepted rev_no=5 rev_id=rev_ekvu2f5kji74mqerjw6df3l4t4 -->

> **Key:** `PROOF-001` · **Type:** `proof` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r5` (`rev_ekvu2f5kji74mqerjw6df3l4t4`)
> **Grounded On:** [FSPEC-001](./FSPEC-001.md)

# PROOF-001: Lean 4.36.0 Formal Proof Suite for `sanctuary-core` (`FSPEC-001`)

## 1. Scope & Grounding

`PROOF-001` binds the Charon + Aeneas extraction of `crates/sanctuary-core` (`lean/SanctuaryCore/SanctuaryCore.lean`) to 21 machine-checked Lean 4.36.0 theorems exported in `lean/SanctuaryCore/Proofs.lean`, backed by modular `lean/SanctuaryCore/SpecModel.lean` + `lean/SanctuaryCore/Refinement.lean` (`<= 1,500 LOC` per authored module) for multi-obligation state machines (`Guard`, `Interactive`, `Mailbox`, `GoalChain`) and direct Aeneas proofs for single-obligation guards/hooks/reminders, gated by `lean/SanctuaryCore/CheckAxioms.lean` and `lean/proof-manifest.json` (`schema_version: 2`, producing `schema_version: 3` attestations).

## 2. Verified Theorem Inventory (21 Theorems, 0 `sorry`, Standard Axioms Only)

1. `SanctuaryCore.Proofs.mailbox_seq_strictly_monotonic` (`HS-FCORE-001`)
2. `SanctuaryCore.Proofs.mailbox_compaction_zero_loss` (`HS-FCORE-002`)
3. `SanctuaryCore.Proofs.mailbox_batch_compaction_zero_loss` (`HS-FCORE-003`)
4. `SanctuaryCore.Proofs.mailbox_mark_applied_and_enqueue_progress` (`HS-FCORE-004`, plus existential admission progress witness for `enqueue_record`)
5. `SanctuaryCore.Proofs.fence_delivery_safety` (`HS-FCORE-005`)
6. `SanctuaryCore.Proofs.fence_guard_predicates_and_transitions_soundness` (`HS-FCORE-006`..`HS-FCORE-013`)
7. `SanctuaryCore.Proofs.security_stop_and_locked_irreversible` (`HS-FCORE-014`..`HS-FCORE-016`)
8. `SanctuaryCore.Proofs.access_rank_total_order_soundness` (`HS-FCORE-017`)
9. `SanctuaryCore.Proofs.input_state_reconcile_soundness` (`HS-FCORE-018`..`HS-FCORE-020`)
10. `SanctuaryCore.Proofs.freeze_unfreeze_fence_roundtrip` (`HS-FCORE-021`, `HS-FCORE-022`)
11. `SanctuaryCore.Proofs.goal_chain_progress_and_termination` (`HS-FCORE-023`..`HS-FCORE-025`)
12. `SanctuaryCore.Proofs.goal_active_guard_soundness` (`HS-FCORE-026`)
13. `SanctuaryCore.Proofs.quiescence_guard_soundness` (`HS-FCORE-027`)
14. `SanctuaryCore.Proofs.wakehook_dedup_and_once_safety` (`HS-FCORE-028`, `HS-FCORE-029`)
15. `SanctuaryCore.Proofs.reminder_due_and_retention_soundness` (`HS-FCORE-030`..`HS-FCORE-032`)
16. `SanctuaryCore.Proofs.reminder_schedule_validation_and_arm_soundness` (`HS-FCORE-033`..`HS-FCORE-035`)
17. `SanctuaryCore.Proofs.interactive_decision_totality_and_exact_admission` (`HS-FCORE-036`)
18. `SanctuaryCore.Proofs.interactive_guard_refusal_and_non_heal_safety` (`HS-FCORE-037`)
19. `SanctuaryCore.Proofs.queue_health_exact_thresholds_and_starvation_orthogonality` (`HS-FCORE-038`)
20. `SanctuaryCore.Proofs.starvation_episode_dedup_and_bounded_visibility` (`HS-FCORE-039`)
21. `SanctuaryCore.Proofs.mailbox_replace_queued_preserves_counters` (`HS-FCORE-040`)

## 3. Anti-Vacuity, Axiom Allowlist & Shell-Seam Coverage

- **Axiom Allowlist:** Strictly `{propext, Classical.choice, Quot.sound}` enforced by `#eval` kernel axiom inspection in `lean/SanctuaryCore/CheckAxioms.lean` and `rust-test 0.2.4` Step C MetaM probe. Zero `sorry`, `admit`, `bv_decide`, `native_decide`, `noncomputable`, `axiom`, `opaque`, `unsafe`, `extern`, or `implemented_by` anywhere in `lean/SanctuaryCore/*.lean`, and zero `lake build` warnings.
- **Anti-Vacuity & SpecModel Transport:** Every exported theorem in `SanctuaryCore.Proofs` names its exact extracted `sanctuary_core.*` call in its elaborated type, proves full-domain `Ok`/`Err` partitions + overlapping-fault witnesses + inductive `Reachable` preservation (`ValidGuard`, `ValidMailbox`, `ValidGoalChain`, `stepStarvationTrace`) + differential refinement (`compact_applied_batch s 1 = compact_one_applied s`), and removes all tautological free-variable arithmetic clauses.
- **Shell-Seam Binding Audit:** `38` `direct_call` entries cover 100% of prod-called `sanctuary-core` functions across `["sanctuary-cli", "sanctuary-store", "sanctuary-transport", "sanctuary-wire"]` (`0` unproven callers, `0` unaudited dependent crates, `0` seam waivers); `2` `model_only` entries (`compact_one_applied`, `apply_guard_command`) bind to executable shell equivalence tests in `crates/sanctuary-transport/tests/delivery_liveness.rs`.

## 4. Reproducible Verification Gate

Verified via `TOOL-004` (`rust-test --project . --remote <build-host> --rev <oid> --worker-sha256 <sha256> --timeout 300 proof-tree --strict-fspec --strict-shell-seam`) with two-commit schema v3 attestation (`Commit A` source -> `Commit B` `lean/proof-attestation.json`) and non-cyclic operational attestations (`PATT-*`).
