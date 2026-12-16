import SanctuaryCore.SpecModel

open Aeneas Aeneas.Std Result sanctuary_core

namespace SanctuaryCore.Refinement

abbrev Rust (α : Type) := Result (core.result.Result α types.CoreError)

def liftResult {α β : Type} (f : α → β) : Verdict α → Rust β
  | .ok x => ok (.Ok (f x))
  | .error e => ok (.Err e)

theorem lift_success {α β : Type} {f : α → β} {v : Verdict α} {y : β}
    (h : liftResult f v = ok (.Ok y)) : ∃ x, v = .ok x ∧ f x = y := by
  cases v <;> simp [liftResult] at h ⊢
  exact h

theorem try_branch_ok {α β : Type} (a : α) :
    core.result.Result.Insts.CoreOpsTry.branch (E := β) (core.result.Result.Ok a) =
      ok (core.ops.control_flow.ControlFlow.Continue a) := by
  rfl

theorem try_branch_err {α β : Type} (e : β) :
    core.result.Result.Insts.CoreOpsTry.branch (T := α) (core.result.Result.Err e) =
      ok (core.ops.control_flow.ControlFlow.Break (core.result.Result.Err e)) := by
  rfl

theorem from_residual_err {α β : Type} (e : β) :
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
      α (core.convert.FromSame β) (core.result.Result.Err e) =
      ok (core.result.Result.Err e) := by
  simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]

/-! ## Scalar arithmetic lemmas (U32 / U64) -/
theorem max_u64_val : types.MAX_U64.val = 18446744073709551615 := by
  unfold types.MAX_U64; decide

theorem max_u32_val : types.MAX_U32.val = 4294967295 := by
  unfold types.MAX_U32; decide

theorem max_reminder_secs_val : types.MAX_REMINDER_SECS.val = 18446744073709551 := by
  unfold types.MAX_REMINDER_SECS; decide

theorem ms_per_sec_val : types.MS_PER_SEC.val = 1000 := by
  unfold types.MS_PER_SEC; decide
theorem uadd_exists {ty} (x y : UScalar ty) (hb : x.val + y.val < 2 ^ ty.numBits) :
    ∃ z, x + y = ok z ∧ z.val = x.val + y.val := by
  have he := UScalar.add_equiv x y
  split at he
  · rename_i z hz
    exact ⟨z, Result.match.isOk.mp hz, he.2.1⟩
  · simp [UScalar.inBounds] at he
    omega
  · exact he.elim

theorem usub_exists {ty} (x y : UScalar ty) (hb : y.val ≤ x.val) :
    ∃ z, x - y = ok z ∧ z.val = x.val - y.val := by
  have he := UScalar.sub_equiv x y
  split at he
  · rename_i z hz
    exact ⟨z, Result.match.isOk.mp hz, by omega⟩
  · omega
  · exact he.elim

theorem umul_exists {ty} (x y : UScalar ty) (hb : x.val * y.val ≤ UScalar.max ty) :
    ∃ z, x * y = ok z ∧ z.val = x.val * y.val := by
  have he := UScalar.mul_equiv x y
  split at he
  · rename_i z hz
    exact ⟨z, Result.match.isOk.mp hz, he.2.1⟩
  · omega
  · exact he.elim

theorem sat_inc_spec (x : Std.U32) :
    ∃ z, hooks.saturating_increment x = ok z ∧
      (x = types.MAX_U32 → z = types.MAX_U32) ∧
      (x ≠ types.MAX_U32 → z.val = x.val + 1) := by
  unfold hooks.saturating_increment
  by_cases hx : x = types.MAX_U32
  · exact ⟨types.MAX_U32, by simp [hx], fun _ => rfl, fun h => absurd hx h⟩
  · have hne : x.val ≠ 4294967295 := by
      intro hv
      apply hx
      apply UScalar.eq_of_val_eq
      rw [max_u32_val]
      exact hv
    have hlt := x.hBounds
    have hb : x.val + (1#u32).val < 2 ^ UScalarTy.U32.numBits := by
      simp [UScalarTy.numBits] at hlt ⊢
      omega
    obtain ⟨z, hz, hzv⟩ := uadd_exists x 1#u32 hb
    refine ⟨z, by simp [hx, hz], fun h => absurd h hx, fun _ => ?_⟩
    rw [hzv]
    rfl


-- The arithmetic proofs produce a bounded scalar before re-encoding its value.
def pack {ty : UScalarTy} (n : Nat) : UScalar ty :=
  UScalar.ofNatCore (n % 2 ^ ty.numBits) (Nat.mod_lt n (Nat.two_pow_pos ty.numBits))

theorem pack_val {ty : UScalarTy} {n : Nat} (h : n < 2 ^ ty.numBits) :
    (pack (ty := ty) n).val = n := by
  simp only [pack, UScalar.ofNatCore_val_eq, Nat.mod_eq_of_lt h]

@[simp] theorem pack_self {ty} (x : UScalar ty) : pack x.val = x :=
  UScalar.eq_of_val_eq (pack_val x.hBounds)

@[simp] theorem pack_zero : (pack 0 : Std.U32) = 0#u32 :=
  UScalar.eq_of_val_eq (pack_val (ty := .U32) (by decide))

@[simp] theorem pack_one : (pack 1 : Std.U32) = 1#u32 :=
  UScalar.eq_of_val_eq (pack_val (ty := .U32) (by decide))

theorem increment32 (x y : Std.U32) (h : x.val < y.val) :
    x + 1#u32 = ok (pack (x.val + 1) : Std.U32) ∧
    (pack (ty := .U32) (x.val + 1)).val = x.val + 1 := by
  have hb : x.val + 1 < 2 ^ UScalarTy.U32.numBits := Nat.lt_of_le_of_lt h y.hBounds
  obtain ⟨z, hz, hv⟩ := uadd_exists x 1#u32 hb
  change z.val = x.val + 1 at hv
  exact ⟨by rw [← hv, pack_self, hz], pack_val hb⟩

theorem increment64 (x : Std.U64) (h : x.val ≠ types.MAX_U64.val) :
    x + 1#u64 = ok (pack (x.val + 1) : Std.U64) ∧
    x.val + 1 < 2 ^ UScalarTy.U64.numBits := by
  have hx := x.hBounds
  have hb : x.val + 1 < 2 ^ UScalarTy.U64.numBits := by
    rw [max_u64_val] at h
    simp only [UScalarTy.numBits] at hx ⊢
    omega
  obtain ⟨z, hz, hv⟩ := uadd_exists x 1#u64 hb
  change z.val = x.val + 1 at hv
  exact ⟨by rw [← hv, pack_self, hz], hb⟩

theorem subtract32 (x y : Std.U32) (h : y.val ≤ x.val) :
    x - y = ok (pack (x.val - y.val) : Std.U32) := by
  obtain ⟨z, hz, hv⟩ := usub_exists x y h
  rw [← hv, pack_self, hz]

attribute [local simp] try_branch_ok try_branch_err from_residual_err

section Guard
open GuardSpec

theorem security (s : State) : fence.check_not_security_stopped s =
    (if latched s then ok (.Err .SecurityStopped) else ok (.Ok ())) := by
  unfold fence.check_not_security_stopped fence.is_security_latched latched
  cases s.security_stopped <;> cases s.input_state <;> simp

theorem delivery_eq (s : State) :
    fence.admit_delivery s = liftResult id (delivery s) := by
  by_cases hl : latched s
  · simp [fence.admit_delivery, security, delivery, hl, liftResult]
  cases ht : s.stop_requested <;> cases hf : s.frozen <;> cases he : s.fence <;>
    cases hi : s.input_state <;>
    simp [fence.admit_delivery, security, delivery, hl, fence.check_not_stop_requested,
      fence.check_not_frozen, fence.check_fence_open, fence.check_input_idle, ht, hf, he, hi, liftResult]

theorem hold (s : State) : fence.hold_fence s = liftResult id (step s .HoldFence) := by
  cases hf : s.frozen <;> cases he : s.fence <;> cases hp : s.pre_freeze_fence <;>
    simp [fence.hold_fence, fence.check_fence_known, fence.check_saved_fence_known,
      fence.with_fence, step, writeFence, hf, he, hp, liftResult]

theorem release (s : State) : fence.release_fence s = liftResult id (step s .ReleaseFence) := by
  by_cases hl : latched s <;> cases hf : s.frozen <;> cases he : s.fence <;>
    simp [fence.release_fence, security, fence.check_not_frozen, fence.with_fence,
      step, hl, hf, he, liftResult]

theorem markUnknown (s : State) :
    fence.mark_fence_unknown s = ok (writeFence s .Unknown) := by
  cases hf : s.frozen <;> simp [fence.mark_fence_unknown, fence.with_fence, hf, writeFence]

theorem setInput (s : State) (i : types.InputState) :
    fence.set_input_state s i = liftResult id (step s (.SetInputState i)) := by
  cases hs : s.security_stopped <;> cases hi : s.input_state <;> cases i <;>
    simp [fence.set_input_state, security, fence.check_not_unknown_to_idle, fence.with_input_state,
      fence.trigger_security_stop, step, latched, hs, hi, liftResult]

private theorem allowed (s : State) (b : Bool) (n : Std.U32) :
    fence.check_reconcile_allowed s b n =
      (if latched s then ok (.Err .SecurityStopped)
       else if s.stop_requested then ok (.Err .SessionStopped)
       else if b = false ∨ n ≠ 0#u32 then ok (.Err .RunnerUnhealthy) else ok (.Ok ())) := by
  by_cases hl : latched s <;> cases ht : s.stop_requested <;> cases b <;>
    by_cases hn : n = 0#u32 <;> simp [fence.check_reconcile_allowed, security,
      fence.check_not_stop_requested, fence.check_runner_healthy, hl, ht, hn]

theorem reconcileInput (s : State) (b : Bool) (n : Std.U32) :
    fence.reconcile_input_state s b n = liftResult id (step s (.ReconcileInputState b n)) := by
  rw [fence.reconcile_input_state, allowed, step, reconcile]
  split_ifs <;> cases hi : s.input_state <;> simp_all [liftResult]

theorem reconcileFence (s : State) (b : Bool) (n : Std.U32) :
    fence.reconcile_fence s b n = liftResult id (step s (.ReconcileFence b n)) := by
  rw [fence.reconcile_fence, allowed, step, reconcile]
  simp only [↓reduceIte, fence.check_not_frozen, fence.with_fence]
  split_ifs <;> cases he : s.fence <;> simp_all [liftResult]

theorem access (s : State) (m cap : types.AccessMode) :
    fence.set_access_mode s m cap = liftResult id (step s (.SetAccessMode m cap)) := by
  cases ha : s.access_mode <;> cases m <;> cases cap <;>
    simp [fence.set_access_mode, fence.check_locked_immutable, fence.check_access_ceiling,
      types.access_rank, step, rank, ha, liftResult]

theorem freeze (s : State) : fence.freeze_session s = liftResult id (step s .Freeze) := by
  cases hf : s.frozen <;> simp [fence.freeze_session, step, hf, liftResult]

theorem thaw (s : State) : fence.unfreeze_session s = liftResult id (step s .Unfreeze) := by
  cases hf : s.frozen <;> simp [fence.unfreeze_session, step, hf, liftResult]

theorem dispatch (s : State) (c : GuardCmd) :
    fence.apply_guard_command s c = liftResult id (step s c) := by
  cases c <;> simp only [fence.apply_guard_command, hold, release, markUnknown, setInput,
    reconcileInput, reconcileFence, access, freeze, thaw, fence.trigger_security_stop,
    fence.request_stop, bind_ok] <;> rfl

end Guard

section Interactive
open interactive InteractiveSpec

theorem delivery_ok_iff (s : GuardSpec.State) :
    GuardSpec.delivery s = .ok () ↔
      s.security_stopped = false ∧ s.stop_requested = false ∧ s.frozen = false ∧
      s.fence = .Open ∧ s.input_state = .Idle := by
  unfold GuardSpec.delivery GuardSpec.latched
  cases s.security_stopped <;> cases s.stop_requested <;> cases s.frozen <;>
    cases s.fence <;> cases s.input_state <;> simp

theorem healBusy_ok_iff (s : GuardSpec.State) :
    (∃ t, healBusy s = .ok t) ↔
      s.security_stopped = false ∧ s.stop_requested = false ∧ s.frozen = false ∧
      s.fence = .Open ∧ s.input_state = .Busy := by
  unfold healBusy GuardSpec.latched
  cases s.security_stopped <;> cases s.stop_requested <;> cases s.frozen <;>
    cases s.fence <;> cases s.input_state <;> simp

theorem heal (s : GuardSpec.State) :
    heal_busy_to_idle s = liftResult id (healBusy s) := by
  rcases s with ⟨fence, pre, input, acc, frozen, stopReq, sec⟩
  cases sec <;> cases input <;>
    simp [heal_busy_to_idle, security, GuardSpec.latched, GuardSpec.step, setInput,
      healBusy, liftResult]
  cases stopReq <;> cases frozen <;> cases fence <;>
    simp [delivery_eq, GuardSpec.delivery, GuardSpec.latched, liftResult]

theorem health (age : Option Std.U64) :
    classify_queue_health age = ok (queueHealth age) := by
  have hw : STARVATION_WARN_MS.val = 60000 := by unfold STARVATION_WARN_MS; decide
  have hc : STARVATION_CRITICAL_MS.val = 180000 := by unfold STARVATION_CRITICAL_MS; decide
  cases age with
  | none => rfl
  | some a =>
    simp only [classify_queue_health, queueHealth, ge_iff_le, UScalar.le_equiv, hw, hc]
    split_ifs <;> rfl

private theorem ready (p : InteractiveProbe) :
    pty_preconditions_met p = ok (Decidable.decide (Ready p)) := by
  unfold pty_preconditions_met Ready
  cases p.host_available <;> cases p.claim_available <;> cases p.eligible_batch_due <;>
    cases p.delivery_policy <;> by_cases hw : p.wait_subscribers = 0#u32 <;>
    cases p.attach_input_cooling_down <;> simp [hw]

private theorem actions (p : InteractiveProbe) :
    decide_pty_action p = ok (InteractiveSpec.decide p) := by
  unfold decide_pty_action InteractiveSpec.decide
  rw [ready]
  by_cases hr : Ready p
  · simp only [eq_true hr, decide_true, bind_ok, ↓reduceIte]
    rcases p with ⟨guard, oldest, waiters, policy, cool, host, claim, due, auth, prompt⟩
    obtain ⟨hhost, hclaim, hdue, hpol, hwait, hcool⟩ := hr
    subst hhost hclaim hdue hpol hwait hcool
    cases oldest with
    | none => simp [Direct, Healing, Eligible]
    | some age =>
      cases ha : GuardSpec.delivery guard with
      | ok u =>
        cases u
        obtain ⟨hsec, hstop, hfr, hfen, hin⟩ := (delivery_ok_iff guard).mp ha
        cases auth <;> cases prompt <;>
          simp [delivery_eq, ha, liftResult, Direct, Healing, Eligible, Ready,
            hsec, hstop, hfr, hfen, hin]
      | error e =>
        have hnd : ¬ (guard.security_stopped = false ∧ guard.stop_requested = false ∧
            guard.frozen = false ∧ guard.fence = .Open ∧ guard.input_state = .Idle) := by
          intro h; rw [(delivery_ok_iff guard).mpr h] at ha; cases ha
        cases he : healBusy guard with
        | ok t =>
          obtain ⟨hsec, hstop, hfr, hfen, hin⟩ := (healBusy_ok_iff guard).mp ⟨t, he⟩
          cases auth <;> cases prompt <;>
            simp [delivery_eq, heal, ha, he, liftResult, Direct, Healing, Eligible, Ready,
              hsec, hstop, hfr, hfen, hin]
        | error e2 =>
          have hnh : ¬ (guard.security_stopped = false ∧ guard.stop_requested = false ∧
              guard.frozen = false ∧ guard.fence = .Open ∧ guard.input_state = .Busy) := by
            intro h
            obtain ⟨t, ht⟩ := (healBusy_ok_iff guard).mpr h
            rw [ht] at he; cases he
          cases auth <;> cases prompt <;>
            simp [delivery_eq, heal, ha, he, liftResult, Direct, Healing, Eligible, Ready,
              hnd, hnh]
  · have nd : ¬ Direct p := fun h => hr h.1.1
    have nh : ¬ Healing p := fun h => hr h.1.1
    simp [eq_false hr, nd, nh]

theorem interactive_eq (p : InteractiveProbe) :
    decide_interactive p = ok ⟨InteractiveSpec.decide p, queueHealth p.oldest_pending_age_ms⟩ := by
  simp [decide_interactive, health, actions]

theorem starvation (s : StarvationEpisode) (q : QueueHealth) :
    step_starvation_episode s q = ok ⟨(stepStarvation s q).1, (stepStarvation s q).2⟩ := by
  cases q <;> cases s <;> simp [step_starvation_episode, stepStarvation, episodeId]
  rename_i x
  by_cases hx : x = types.MAX_U64
  · simp [hx, nextId, max_u64_val]
  · obtain ⟨ha, hb⟩ := increment64 x (fun h => hx (UScalar.eq_of_val_eq h))
    have he : nextId x = pack (x.val + 1) := by
      apply UScalar.eq_of_val_eq
      simp only [nextId, hb, ↓reduceDIte, UScalar.ofNatCore_val_eq, pack_val hb]
    simp [hx, ha, he]

end Interactive

section Mail
open MailboxSpec

def viewMail (s : mailbox.MailboxState) : State :=
  ⟨s.sequence.val, s.record_count.val, s.applied_count.val, s.max_records.val, s.notification_active⟩

def liftMail (s : State) : mailbox.MailboxState :=
  ⟨pack s.sequence, pack s.records, pack s.applied, pack s.max_records, s.notifying⟩

@[simp] theorem liftMail_viewMail (s : mailbox.MailboxState) : liftMail (viewMail s) = s := by
  cases s
  simp [liftMail, viewMail]

def liftEnqueue (o : State × Nat) : mailbox.EnqueueOutcome :=
  ⟨liftMail o.1, pack o.1.sequence, pack o.2⟩

theorem consistent (s : mailbox.MailboxState) :
    mailbox.check_mailbox_consistent s =
      (if ValidMailbox (viewMail s) then ok (.Ok ()) else ok (.Err .InvalidCompaction)) := by
  unfold mailbox.check_mailbox_consistent ValidMailbox viewMail
  simp only [gt_iff_lt, UScalar.lt_equiv]
  split_ifs <;> first | rfl | omega

theorem compactOne_eq (s : mailbox.MailboxState) :
    mailbox.compact_one_applied s = liftResult liftMail (compactOne (viewMail s)) := by
  rw [mailbox.compact_one_applied, consistent, compactOne]
  by_cases h : ValidMailbox (viewMail s)
  · simp only [eq_true h, not_true_eq_false, ↓reduceIte, try_branch_ok, bind_ok]
    by_cases b : s.notification_active = true ∨ s.applied_count.val = 0
    · rcases b with hn | ha
      · simp [mailbox.check_compactable, viewMail, hn, liftResult]
      · have he : s.applied_count = 0#u32 := UScalar.eq_of_val_eq ha
        cases hn : s.notification_active <;> simp [mailbox.check_compactable, viewMail, he, hn, liftResult]
    · obtain ⟨hn, ha⟩ := not_or.mp b
      have hp : 1 ≤ s.applied_count.val := by omega
      have hr : 1 ≤ s.record_count.val := Nat.le_trans hp h.1
      have he : s.applied_count ≠ 0#u32 := fun he => ha (UScalar.val_eq_of_eq he)
      simp [mailbox.check_compactable, he, hn, ha, viewMail, liftResult, liftMail, trim,
        subtract32 s.record_count 1#u32 hr, subtract32 s.applied_count 1#u32 hp]
  · simp [eq_false h, liftResult]

theorem compactBatch_eq (s : mailbox.MailboxState) (k : Std.U32) :
    mailbox.compact_applied_batch s k = liftResult liftMail (compactBatch (viewMail s) k.val) := by
  rw [mailbox.compact_applied_batch, consistent, compactBatch]
  by_cases h : ValidMailbox (viewMail s)
  · simp only [eq_true h, not_true_eq_false, ↓reduceIte, try_branch_ok, bind_ok]
    by_cases hz : k = 0#u32
    · simp [hz, liftResult, liftMail, viewMail]
    have hne : k.val ≠ 0 := fun he => hz (UScalar.eq_of_val_eq he)
    by_cases b : s.notification_active = true ∨ s.applied_count.val < k.val
    · rcases b with hn | ha
      · simp [hz, hne, hn, viewMail, liftResult]
      · cases hn : s.notification_active <;> simp [hz, hne, hn, ha, viewMail, liftResult]
    · obtain ⟨hn, ha⟩ := not_or.mp b
      have hp := Nat.le_of_not_lt ha
      have hr : k.val ≤ s.record_count.val := Nat.le_trans hp h.1
      simp [hz, hne, hn, ha, viewMail, liftResult, liftMail, trim,
        subtract32 _ _ hr, subtract32 _ _ hp]
  · simp [eq_false h, liftResult]

theorem mark_eq (s : mailbox.MailboxState) :
    mailbox.mark_applied s = liftResult liftMail (mark (viewMail s)) := by
  rw [mailbox.mark_applied, consistent, mark]
  by_cases h : ValidMailbox (viewMail s)
  · simp only [eq_true h, not_true_eq_false, false_or, ↓reduceIte, try_branch_ok, bind_ok]
    by_cases he : s.applied_count = s.record_count
    · simp [he, viewMail, liftResult]
    have hn : s.applied_count.val ≠ s.record_count.val := fun hv => he (UScalar.eq_of_val_eq hv)
    have lt : s.applied_count.val < s.record_count.val := Nat.lt_of_le_of_ne h.1 hn
    simp [he, hn, viewMail, liftResult, liftMail, (increment32 _ _ lt).1]
  · simp [eq_false h, liftResult]

theorem replace_eq (s : mailbox.MailboxState) (c : mailbox.CandidateState) :
    mailbox.replace_queued_record s c = liftResult liftMail (replaceQueued (viewMail s) c) := by
  rcases s with ⟨seq, rec, app, maxr, notif⟩
  rw [mailbox.replace_queued_record.eq_def, consistent, replaceQueued.eq_def]
  by_cases h : ValidMailbox (viewMail ⟨seq, rec, app, maxr, notif⟩)
  · simp only [eq_true h, not_true_eq_false, ↓reduceIte, try_branch_ok, bind_ok]
    cases notif
    · cases c with
      | Queued =>
        by_cases he : app = rec
        · simp [he, viewMail, liftResult]
        · have hne : app.val ≠ rec.val := fun hv => he (UScalar.eq_of_val_eq hv)
          simp [he, hne, viewMail, liftResult, liftMail]
      | Unknown => simp [viewMail, liftResult]
      | Applied => simp [viewMail, liftResult]
    · simp [viewMail, liftResult]
  · simp [eq_false h, liftResult]

private theorem room (s : mailbox.MailboxState) (v : ValidMailbox (viewMail s))
    (full : ¬ s.record_count.val < s.max_records.val) :
    mailbox.make_room s =
      if s.notification_active = true ∨ s.applied_count.val = 0 then
        ok (.Err .QueueCapacityExceeded)
      else ok (.Ok ⟨liftMail (trim (viewMail s) 1), 1#u32⟩) := by
  rw [mailbox.make_room, compactOne_eq, compactOne]
  simp only [eq_true v, not_true_eq_false, ↓reduceIte, UScalar.lt_equiv, full]
  by_cases b : s.notification_active = true ∨ s.applied_count.val = 0 <;>
    simp [viewMail, b, liftResult]

theorem enqueue_eq (s : mailbox.MailboxState) :
    mailbox.enqueue_record s = liftResult liftEnqueue (enqueue (viewMail s)) := by
  rw [mailbox.enqueue_record, mailbox.check_sequence_available, consistent, enqueue]
  by_cases hx : s.sequence = types.MAX_U64
  · have he : (viewMail s).sequence = types.MAX_U64.val := UScalar.val_eq_of_eq hx
    simp [hx, he, liftResult]
  have ne : s.sequence.val ≠ types.MAX_U64.val := fun he => hx (UScalar.eq_of_val_eq he)
  have ns : (viewMail s).sequence ≠ types.MAX_U64.val := ne
  have inc := (increment64 _ ne).1
  by_cases v : ValidMailbox (viewMail s)
  · simp only [hx, ns, eq_true v, not_true_eq_false, ↓reduceIte, try_branch_ok, bind_ok]
    by_cases space : s.record_count.val < s.max_records.val
    · simp [mailbox.make_room, space, inc, (increment32 _ _ space).1, liftResult,
        liftEnqueue, liftMail, appendRecord, viewMail]
    rw [room s v space]
    by_cases b : s.notification_active = true ∨ s.applied_count.val = 0
    · simp [viewMail, space, b, liftResult]
    have pos : 0 < s.record_count.val :=
      Nat.lt_of_lt_of_le (Nat.pos_of_ne_zero (not_or.mp b).2) v.1
    have lt : s.record_count.val - 1 < s.record_count.val := by omega
    have hv : (pack (ty := .U32) (s.record_count.val - 1)).val = s.record_count.val - 1 :=
      pack_val (Nat.lt_trans lt s.record_count.hBounds)
    have plus := (increment32 (pack (s.record_count.val - 1)) s.record_count
      (by rw [hv]; exact lt)).1
    rw [hv] at plus
    simp [viewMail, space, b, liftResult, liftMail, liftEnqueue, appendRecord, trim, inc, plus]
  · simp [hx, ns, eq_false v, liftResult]

theorem trim_view (s : mailbox.MailboxState) (k : Nat) :
    viewMail (liftMail (trim (viewMail s) k)) = trim (viewMail s) k := by
  have hr := pack_val (ty := .U32)
    (Nat.lt_of_le_of_lt (Nat.sub_le s.record_count.val k) s.record_count.hBounds)
  have ha := pack_val (ty := .U32)
    (Nat.lt_of_le_of_lt (Nat.sub_le s.applied_count.val k) s.applied_count.hBounds)
  simp [viewMail, liftMail, trim, hr, ha]

theorem enqueued_view {s : mailbox.MailboxState} {o : mailbox.EnqueueOutcome}
    (h : mailbox.enqueue_record s = ok (.Ok o)) :
    enqueue (viewMail s) = .ok (viewMail o.state, o.evicted_applied.val) ∧
    o.state.sequence = o.assigned_sequence := by
  rw [enqueue_eq] at h
  obtain ⟨⟨t, k⟩, he, rfl⟩ := lift_success h
  obtain ⟨v, seq, small, _, _, _, cap⟩ := enqueued he
  have ne : s.sequence.val ≠ types.MAX_U64.val := by
    intro hx
    have hu : (viewMail s).sequence = types.MAX_U64.val := hx
    simp [enqueue, hu] at he
  have hs : t.sequence < 2 ^ UScalarTy.U64.numBits := by
    rw [seq]
    exact (increment64 _ ne).2
  have hm : t.max_records < 2 ^ UScalarTy.U32.numBits := by
    rw [cap]
    exact s.max_records.hBounds
  have hr := Nat.lt_of_le_of_lt v.2 hm
  have ha := Nat.lt_of_le_of_lt v.1 hr
  have hk : k < 2 ^ UScalarTy.U32.numBits := Nat.lt_of_le_of_lt small (by decide)
  refine ⟨?_, rfl⟩
  rw [he]
  simp [viewMail, liftEnqueue, liftMail, pack_val hs, pack_val hm, pack_val hr, pack_val ha, pack_val hk]

end Mail

section Goals
open GoalSpec

def viewGoal (g : goal.GoalChainState) : Chain :=
  ⟨g.state, g.current_index.val, g.step_count.val, g.nudges_sent.val, g.max_nudges.val, g.grace_ms.val⟩

def liftGoal (g : Chain) : goal.GoalChainState :=
  ⟨g.state, pack g.current_index, pack g.step_count, pack g.nudges_sent,
    pack g.max_nudges, pack g.grace_ms⟩

def liftStep (o : Chain × types.GoalAction) : goal.GoalStepOutcome := ⟨liftGoal o.1, o.2⟩

theorem quiet (p : goal.QuiescenceProbe) (d : Std.U64) :
    goal.is_truly_quiescent p d = ok (decide (Quiet p d.val)) := by
  unfold goal.is_truly_quiescent Quiet
  cases p.input_state <;> cases p.frozen <;> by_cases hb : p.background_work = 0#u32 <;>
    simp [hb, ge_iff_le, UScalar.le_equiv]

theorem start_eq (n m : Std.U32) (d : Std.U64) :
    goal.goal_set n m d = liftResult liftGoal (start n.val m.val d.val) := by
  have hn : n = 0#u32 ↔ n.val = 0 := UScalar.eq_equiv _ _
  have hm : m = 0#u32 ↔ m.val = 0 := UScalar.eq_equiv _ _
  have hd : d = 0#u64 ↔ d.val = 0 := UScalar.eq_equiv _ _
  by_cases a : n.val = 0 <;> by_cases b : m.val = 0 <;> by_cases c : d.val = 0 <;>
    simp [goal.goal_set, goal.check_positive_u32, goal.check_positive_grace,
      start, hn, hm, hd, a, b, c, liftResult, liftGoal]

theorem start_view {n m : Std.U32} {d : Std.U64} {g : goal.GoalChainState}
    (h : goal.goal_set n m d = ok (.Ok g)) :
    start n.val m.val d.val = .ok (viewGoal g) := by
  rw [start_eq] at h
  unfold start at h ⊢
  by_cases bad : n.val = 0 ∨ m.val = 0 ∨ d.val = 0
  · simp [bad, liftResult] at h
  simp only [bad, ↓reduceIte] at h ⊢
  simp [liftResult, liftGoal] at h
  subst g
  rfl

theorem active (st : types.GoalState) :
    goal.check_goal_active st =
      if st = .Active then ok (.Ok ()) else ok (.Err .GoalNotActive) := by
  cases st <;> simp [goal.check_goal_active]

theorem advance_eq (g : goal.GoalChainState) (b : Bool) :
    goal.goal_advance g b = liftResult liftStep (step (viewGoal g) (.advance b)) := by
  rw [goal.goal_advance, active, step]
  by_cases ha : g.state = .Active
  · cases b with
    | false => simp [goal.check_predicate, viewGoal, ha, liftResult]
    | true =>
      by_cases h : g.current_index.val < g.step_count.val
      · obtain ⟨inc, hv⟩ := increment32 _ _ h
        by_cases hn : g.current_index.val + 1 < g.step_count.val <;>
          simp [goal.check_predicate, goal.check_index_in_range, viewGoal, ha, h, inc, hv,
            hn, liftResult, liftStep, liftGoal]
      · simp [goal.check_predicate, goal.check_index_in_range, viewGoal, ha, h, liftResult]
  · simp [viewGoal, ha, liftResult]

theorem nudge_eq (g : goal.GoalChainState) (p : goal.QuiescenceProbe) :
    goal.goal_nudge g p = liftResult liftStep (step (viewGoal g) (.nudge p)) := by
  rw [goal.goal_nudge, active, step]
  by_cases ha : g.state = .Active
  · by_cases hq : Quiet p g.grace_ms.val
    · by_cases h : g.nudges_sent.val < g.max_nudges.val
      · obtain ⟨inc, hv⟩ := increment32 _ _ h
        by_cases hn : g.nudges_sent.val + 1 < g.max_nudges.val <;>
          simp [goal.check_quiescent, quiet, goal.check_nudges_in_range, viewGoal,
            ha, hq, h, inc, hv, hn, liftResult, liftStep, liftGoal]
      · simp [goal.check_quiescent, quiet, goal.check_nudges_in_range, viewGoal, ha, hq, h, liftResult]
    · simp [goal.check_quiescent, quiet, viewGoal, ha, hq, liftResult]
  · simp [viewGoal, ha, liftResult]

theorem goal_view {g : goal.GoalChainState} {c : Op} {o : goal.GoalStepOutcome}
    (h : liftResult liftStep (step (viewGoal g) c) = ok (.Ok o)) :
    step (viewGoal g) c = .ok (viewGoal o.state, o.action) := by
  obtain ⟨⟨t, a⟩, he, rfl⟩ := lift_success h
  rw [he]
  have ha : g.state = .Active := by
    by_contra hn
    simp [step, viewGoal, hn] at he
  have hi (lt : g.current_index.val < g.step_count.val) := (increment32 _ _ lt).2
  have hn (lt : g.nudges_sent.val < g.max_nudges.val) := (increment32 _ _ lt).2
  cases c with
  | advance b =>
    simp only [step, viewGoal, ha, ne_eq, not_true_eq_false, ↓reduceIte] at he
    cases b with
    | false => simp at he
    | true =>
      simp only [Bool.true_eq_false, ↓reduceIte] at he
      split_ifs at he <;> simp at he <;> rcases he with ⟨rfl, rfl⟩ <;>
        simp (disch := assumption) [viewGoal, liftStep, liftGoal, hi]
  | nudge p =>
    simp only [step, viewGoal, ha, ne_eq, not_true_eq_false, ↓reduceIte] at he
    split_ifs at he <;> simp at he <;> rcases he with ⟨rfl, rfl⟩ <;>
      simp (disch := assumption) [viewGoal, liftStep, liftGoal, hn]

end Goals
end SanctuaryCore.Refinement
