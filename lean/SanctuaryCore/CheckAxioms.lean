import Lean
import SanctuaryCore.Proofs

/-!
Kernel dependency gate for `CONF-006` and `HS-VCORE-012`.
Check the transitive dependencies of every export, including its model and refinement lemmas.
-/

namespace SanctuaryCore.CheckAxioms

open Lean

private def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

private def requiredTheorems : List Name :=
  [ ``SanctuaryCore.Proofs.mailbox_seq_strictly_monotonic
  , ``SanctuaryCore.Proofs.mailbox_compaction_zero_loss
  , ``SanctuaryCore.Proofs.mailbox_batch_compaction_zero_loss
  , ``SanctuaryCore.Proofs.fence_delivery_safety
  , ``SanctuaryCore.Proofs.security_stop_and_locked_irreversible
  , ``SanctuaryCore.Proofs.input_state_reconcile_soundness
  , ``SanctuaryCore.Proofs.goal_chain_progress_and_termination
  , ``SanctuaryCore.Proofs.quiescence_guard_soundness
  , ``SanctuaryCore.Proofs.wakehook_dedup_and_once_safety
  , ``SanctuaryCore.Proofs.reminder_due_and_retention_soundness
  , ``SanctuaryCore.Proofs.freeze_unfreeze_fence_roundtrip
  , ``SanctuaryCore.Proofs.interactive_decision_totality_and_exact_admission
  , ``SanctuaryCore.Proofs.interactive_guard_refusal_and_non_heal_safety
  , ``SanctuaryCore.Proofs.queue_health_exact_thresholds_and_starvation_orthogonality
  , ``SanctuaryCore.Proofs.starvation_episode_dedup_and_bounded_visibility
  , ``SanctuaryCore.Proofs.fence_guard_predicates_and_transitions_soundness
  , ``SanctuaryCore.Proofs.access_rank_total_order_soundness
  , ``SanctuaryCore.Proofs.goal_active_guard_soundness
  , ``SanctuaryCore.Proofs.mailbox_mark_applied_and_enqueue_progress
  , ``SanctuaryCore.Proofs.mailbox_replace_queued_preserves_counters
  , ``SanctuaryCore.Proofs.reminder_schedule_validation_and_arm_soundness
  ]

#eval show MetaM Unit from do
  for thm in requiredTheorems do
    let axioms ← collectAxioms thm
    for ax in axioms do
      if !allowedAxioms.contains ax then
        throwError "Disallowed dependency {ax} in theorem {thm}"
  logInfo m!"CheckAxioms: {requiredTheorems.length} theorems use only standard axioms"

end SanctuaryCore.CheckAxioms
