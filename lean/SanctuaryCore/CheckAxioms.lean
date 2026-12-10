import Lean
import SanctuaryCore.Proofs

/-!
Kernel axiom hygiene gate (`CONF-006`, `HS-VCORE-012`).
Fails the build unless every required safety theorem in `SanctuaryCore.Proofs` depends only on
Lean 4's standard axioms `{propext, Classical.choice, Quot.sound}`: no unfinished proofs and no
opaque extraction axioms.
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
  , ``SanctuaryCore.Proofs.reminder_schedule_validation_and_arm_soundness
  ]

#eval show MetaM Unit from do
  for thm in requiredTheorems do
    let axioms ← collectAxioms thm
    for ax in axioms do
      if !allowedAxioms.contains ax then
        throwError "FORBIDDEN AXIOM {ax} used by theorem {thm}"
  logInfo m!"CheckAxioms: {requiredTheorems.length} theorems use only standard axioms"

end SanctuaryCore.CheckAxioms
