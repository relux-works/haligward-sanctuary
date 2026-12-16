import SanctuaryCore.Refinement

open Aeneas Aeneas.Std Result sanctuary_core

namespace SanctuaryCore.Proofs
open Refinement

section Mail
open MailboxSpec

-- The complete decision covers all overlaps, including a full inconsistent window at MAX.
theorem mailbox_seq_strictly_monotonic (s : mailbox.MailboxState) (o : mailbox.EnqueueOutcome) :
    mailbox.enqueue_record s = liftResult liftEnqueue (enqueue (viewMail s)) ∧
    (s.sequence = types.MAX_U64 → mailbox.enqueue_record s = ok (.Err .SequenceExhausted)) ∧
    (s.sequence ≠ types.MAX_U64 → ¬ ValidMailbox (viewMail s) →
      mailbox.enqueue_record s = ok (.Err .InvalidCompaction)) ∧
    (s.sequence ≠ types.MAX_U64 → ValidMailbox (viewMail s) →
      s.record_count = s.max_records → (s.notification_active = true ∨ s.applied_count.val = 0) →
      mailbox.enqueue_record s = ok (.Err .QueueCapacityExceeded)) ∧
    mailbox.enqueue_record ⟨types.MAX_U64, 0#u32, 1#u32, 0#u32, true⟩ =
      ok (.Err .SequenceExhausted) ∧
    (mailbox.enqueue_record s = ok (.Ok o) →
      o.assigned_sequence.val = s.sequence.val + 1 ∧ o.state.sequence = o.assigned_sequence ∧
      s.sequence.val < o.state.sequence.val ∧ ValidMailbox (viewMail o.state) ∧
      o.evicted_applied.val ≤ 1 ∧ o.state.applied_count.val ≤ s.applied_count.val ∧
      o.state.record_count.val - o.state.applied_count.val =
        s.record_count.val - s.applied_count.val + 1 ∧
      o.state.max_records = s.max_records ∧ o.state.notification_active = s.notification_active) := by
  have ne (h : s.sequence ≠ types.MAX_U64) : (viewMail s).sequence ≠ types.MAX_U64.val :=
    fun e => h (UScalar.eq_of_val_eq e)
  refine ⟨enqueue_eq s, ?_, ?_, ?_, ?_, ?_⟩
  · intro hx
    simp [enqueue_eq, enqueue, viewMail, hx, liftResult]
  · intro hx hv
    simp [enqueue_eq, enqueue, ne hx, eq_false hv, liftResult]
  · intro hx hv hf hb
    rw [enqueue_eq, enqueue, ite_eq_right (fun h => absurd h (ne hx)),
      ite_eq_right (fun h => absurd hv h)]
    simp [viewMail, hf, hb, liftResult]
  · simp [enqueue_eq, enqueue, viewMail, liftResult]
  · intro h
    obtain ⟨he, hs⟩ := enqueued_view h
    obtain ⟨v, seq, small, recs, app, notif, cap⟩ := enqueued he
    have vs : ValidMailbox (viewMail s) := by
      by_contra hn
      unfold enqueue at he
      split_ifs at he
    have bounds := v.1
    have sbounds := vs.1
    simp only [viewMail] at seq recs app bounds sbounds
    exact ⟨hs ▸ seq, hs, by omega, v, small, by omega, by omega, UScalar.eq_of_val_eq cap, notif⟩

private theorem compact_frame {s c : mailbox.MailboxState} {k : Std.U32}
    (h : mailbox.compact_applied_batch s k = ok (.Ok c)) :
    ValidMailbox (viewMail s) ∧ ValidMailbox (viewMail c) ∧
    (k.val = 0 ∨ (s.notification_active = false ∧ k.val ≤ s.applied_count.val)) ∧
    c.sequence = s.sequence ∧ c.max_records = s.max_records ∧
    c.notification_active = s.notification_active ∧
    c.record_count.val + k.val = s.record_count.val ∧
    c.applied_count.val + k.val = s.applied_count.val ∧
    c.record_count.val - c.applied_count.val = s.record_count.val - s.applied_count.val := by
  rw [compactBatch_eq] at h
  obtain ⟨t, ht, rfl⟩ := lift_success h
  have valid : ValidMailbox (viewMail s) := by
    by_contra hn
    simp [compactBatch, hn] at ht
  have ht' : t = trim (viewMail s) k.val ∧
      (k.val = 0 ∨ (s.notification_active = false ∧ k.val ≤ s.applied_count.val)) := by
    rw [compactBatch, ite_eq_right (fun hn => absurd valid hn)] at ht
    by_cases hz : k.val = 0
    · simp [hz] at ht
      subst t
      simp [hz, trim]
    rw [ite_eq_right (fun h => absurd h hz)] at ht
    split at ht
    · contradiction
    · rename_i hb
      cases ht
      simp [viewMail] at hb
      exact ⟨rfl, .inr hb⟩
  obtain ⟨rfl, allowed⟩ := ht'
  refine ⟨valid, ?_, allowed, ?_⟩
  · rw [trim_view]
    simp only [ValidMailbox, trim, viewMail] at valid ⊢
    omega
  · have hr := congrArg State.records (trim_view s k.val)
    have ha := congrArg State.applied (trim_view s k.val)
    simp only [ValidMailbox, viewMail, trim, liftMail] at valid hr ha ⊢
    simp [hr, ha]
    omega

theorem mailbox_compaction_zero_loss (s : mailbox.MailboxState) :
    mailbox.compact_one_applied s = liftResult liftMail (compactOne (viewMail s)) ∧
    mailbox.compact_applied_batch s 1#u32 = mailbox.compact_one_applied s ∧
    (¬ ValidMailbox (viewMail s) → mailbox.compact_one_applied s = ok (.Err .InvalidCompaction)) ∧
    (ValidMailbox (viewMail s) → (s.notification_active = true ∨ s.applied_count.val = 0) →
      mailbox.compact_one_applied s = ok (.Err .QueueCapacityExceeded)) ∧
    (ValidMailbox (viewMail s) → s.notification_active = false → 0 < s.applied_count.val →
      ∃ c, mailbox.compact_one_applied s = ok (.Ok c)) ∧
    (∀ c, mailbox.compact_one_applied s = ok (.Ok c) →
      s.notification_active = false ∧ 0 < s.applied_count.val ∧ c.sequence = s.sequence ∧
      c.max_records = s.max_records ∧ c.notification_active = s.notification_active ∧
      c.record_count.val + 1 = s.record_count.val ∧ c.applied_count.val + 1 = s.applied_count.val ∧
      c.record_count.val - c.applied_count.val = s.record_count.val - s.applied_count.val) := by
  have eq : mailbox.compact_applied_batch s 1#u32 = mailbox.compact_one_applied s := by
    simp [compactBatch_eq, compactOne_eq, single]
  refine ⟨compactOne_eq s, eq, ?_, ?_, ?_, ?_⟩
  · intro h; simp [compactOne_eq, compactOne, eq_false h, liftResult]
  · intro h b
    have hb : (viewMail s).notifying = true ∨ (viewMail s).applied = 0 := b
    simp [compactOne_eq, compactOne, eq_true h, hb, liftResult]
  · intro h hn hp
    rw [compactOne_eq, compactOne, ite_eq_right (fun x => absurd h x)]
    simp [viewMail, hn, Nat.ne_of_gt hp, liftResult]
  · intro c hc
    rw [← eq] at hc
    obtain ⟨_, _, b, frame⟩ := compact_frame hc
    change 1 = 0 ∨ (s.notification_active = false ∧ 1 ≤ s.applied_count.val) at b
    obtain ⟨hn, hp⟩ := b.resolve_left (by decide)
    exact ⟨hn, hp, frame⟩

theorem mailbox_batch_compaction_zero_loss (s : mailbox.MailboxState) (k : Std.U32) :
    mailbox.compact_applied_batch s k = liftResult liftMail (compactBatch (viewMail s) k.val) ∧
    (ValidMailbox (viewMail s) → mailbox.compact_applied_batch s k =
      liftResult liftMail (iterate k.val compactOne (viewMail s))) ∧
    (ValidMailbox (viewMail s) →
      (k.val = 0 ∨ (s.notification_active = false ∧ k.val ≤ s.applied_count.val)) →
      ∃ c, mailbox.compact_applied_batch s k = ok (.Ok c)) ∧
    (s.applied_count.val < k.val →
      mailbox.compact_applied_batch s k =
        ok (.Err (if ValidMailbox (viewMail s) then .QueueCapacityExceeded else .InvalidCompaction)) ∧
      stepTrace (viewMail s) [.compact k.val] = viewMail s) ∧
    (∀ c, mailbox.compact_applied_batch s k = ok (.Ok c) →
      ValidMailbox (viewMail s) ∧ ValidMailbox (viewMail c) ∧
      (k.val = 0 ∨ (s.notification_active = false ∧ k.val ≤ s.applied_count.val)) ∧
      c.sequence = s.sequence ∧ c.max_records = s.max_records ∧
      c.notification_active = s.notification_active ∧
      c.record_count.val + k.val = s.record_count.val ∧
      c.applied_count.val + k.val = s.applied_count.val ∧
      c.record_count.val - c.applied_count.val = s.record_count.val - s.applied_count.val) ∧
    (∀ ops, ValidMailbox (viewMail s) → ValidMailbox (stepTrace (viewMail s) ops)) := by
  refine ⟨compactBatch_eq s k, ?_, ?_, ?_, fun _ h => compact_frame h, trace _⟩
  · intro v; rw [compactBatch_eq, batch _ _ v]
  · intro v allowed
    rw [compactBatch_eq, compactBatch, ite_eq_right (fun x => absurd v x)]
    rcases allowed with hz | ⟨hn, hk⟩
    · simp [hz, liftResult]
    · by_cases hz : k.val = 0 <;> simp [viewMail, hz, hn, Nat.not_lt.mpr hk, liftResult]
  · intro h
    obtain ⟨e, same⟩ := atomic (viewMail s) k.val h
    exact ⟨by rw [compactBatch_eq, e]; rfl, same⟩

theorem mailbox_mark_applied_and_enqueue_progress (s : mailbox.MailboxState) :
    mailbox.mark_applied s = liftResult liftMail (mark (viewMail s)) ∧
    (s.applied_count.val < s.record_count.val → s.record_count.val ≤ s.max_records.val →
      ∃ t, mailbox.mark_applied s = ok (.Ok t) ∧ t.sequence = s.sequence ∧
        t.record_count = s.record_count ∧ t.applied_count.val = s.applied_count.val + 1) ∧
    (s.sequence.val < types.MAX_U64.val → ValidMailbox (viewMail s) →
      (s.record_count.val < s.max_records.val ∨ (s.notification_active = false ∧ 0 < s.applied_count.val)) →
      ∃ o, mailbox.enqueue_record s = ok (.Ok o) ∧ o.assigned_sequence.val = s.sequence.val + 1) := by
  refine ⟨mark_eq s, ?_, ?_⟩
  · intro h b
    simp [mark_eq, mark, ValidMailbox, viewMail, Nat.le_of_lt h, Nat.ne_of_lt h, b, liftResult,
      liftMail, (increment32 _ _ h).2]
  · intro h v room
    have existsOk : ∃ o, mailbox.enqueue_record s = ok (.Ok o) := by
      have hn : (viewMail s).sequence ≠ types.MAX_U64.val := Nat.ne_of_lt h
      rw [enqueue_eq, enqueue, ite_eq_right (fun x => absurd x hn),
        ite_eq_right (fun x => absurd v x)]
      simp only [viewMail]
      by_cases hsp : s.record_count.val < s.max_records.val
      · exact ⟨liftEnqueue (appendRecord (viewMail s), 0), by simp [hsp, viewMail, liftResult]⟩
      · obtain ⟨hnf, hap⟩ := room.resolve_left hsp
        have hnb : ¬ (s.notification_active = true ∨ s.applied_count.val = 0) := by
          simp [hnf, Nat.ne_of_gt hap]
        exact ⟨liftEnqueue (appendRecord (trim (viewMail s) 1), 1),
          by simp [hsp, hnb, viewMail, liftResult]⟩
    obtain ⟨o, ho⟩ := existsOk
    exact ⟨o, ho, ((mailbox_seq_strictly_monotonic s o).2.2.2.2.2 ho).1⟩

theorem mailbox_replace_queued_preserves_counters
    (s : mailbox.MailboxState) (c : mailbox.CandidateState) :
    mailbox.replace_queued_record s c = liftResult liftMail (replaceQueued (viewMail s) c) ∧
    (∀ t, mailbox.replace_queued_record s c = ok (.Ok t) ↔
      ValidMailbox (viewMail s) ∧ s.notification_active = false ∧ c = .Queued ∧
      s.applied_count.val < s.record_count.val ∧ t = s) ∧
    (¬ ValidMailbox (viewMail s) →
      mailbox.replace_queued_record s c = ok (.Err .InvalidCompaction)) ∧
    (ValidMailbox (viewMail s) → s.notification_active = true →
      mailbox.replace_queued_record s c = ok (.Err .QueueCapacityExceeded)) ∧
    (ValidMailbox (viewMail s) → s.notification_active = false → c ≠ .Queued →
      mailbox.replace_queued_record s c = ok (.Err .RecordNotQueued)) ∧
    (ValidMailbox (viewMail s) → s.notification_active = false → c = .Queued →
      s.applied_count = s.record_count →
      mailbox.replace_queued_record s c = ok (.Err .InvalidCompaction)) ∧
    mailbox.replace_queued_record ⟨7#u64, 3#u32, 2#u32, 32#u32, false⟩ .Queued =
      ok (.Ok ⟨7#u64, 3#u32, 2#u32, 32#u32, false⟩) ∧
    mailbox.replace_queued_record ⟨7#u64, 2#u32, 3#u32, 32#u32, true⟩ .Unknown =
      ok (.Err .InvalidCompaction) ∧
    mailbox.replace_queued_record ⟨7#u64, 3#u32, 3#u32, 32#u32, true⟩ .Applied =
      ok (.Err .QueueCapacityExceeded) ∧
    mailbox.replace_queued_record ⟨7#u64, 3#u32, 3#u32, 32#u32, false⟩ .Unknown =
      ok (.Err .RecordNotQueued) ∧
    mailbox.replace_queued_record ⟨7#u64, 3#u32, 3#u32, 32#u32, false⟩ .Queued =
      ok (.Err .InvalidCompaction) ∧
    (∀ ops, ValidMailbox (viewMail s) → ValidMailbox (stepTrace (viewMail s) ops)) := by
  refine ⟨replace_eq s c, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, trace _⟩
  · intro t
    rw [replace_eq]
    constructor
    · intro h
      obtain ⟨u, hu, rfl⟩ := lift_success h
      rw [replaceQueued.eq_def] at hu
      by_cases hv : ValidMailbox (viewMail s)
      · simp only [eq_true hv, not_true_eq_false, ↓reduceIte] at hu
        cases hn : s.notification_active
        · have hvn : (viewMail s).notifying = false := hn
          simp only [hvn, Bool.false_eq_true, ↓reduceIte] at hu
          cases c with
          | Queued =>
            by_cases he : (viewMail s).applied = (viewMail s).records
            · simp only [eq_true he, ↓reduceIte] at hu
              cases hu
            · simp only [eq_false he, ↓reduceIte] at hu
              cases hu
              have hlt : s.applied_count.val < s.record_count.val := Nat.lt_of_le_of_ne hv.1 he
              exact ⟨hv, rfl, rfl, hlt, liftMail_viewMail s⟩
          | Unknown => cases hu
          | Applied => cases hu
        · have hvn : (viewMail s).notifying = true := hn
          simp only [hvn, ↓reduceIte] at hu
          cases hu
      · simp only [eq_false hv, not_false_eq_true, ↓reduceIte] at hu
        cases hu
    · rintro ⟨hv, hn, rfl, hlt, rfl⟩
      have hvn : (viewMail t).notifying = false := hn
      have hne : (viewMail t).applied ≠ (viewMail t).records := Nat.ne_of_lt hlt
      rw [replaceQueued.eq_def]
      simp only [eq_true hv, not_true_eq_false, ↓reduceIte, hvn, Bool.false_eq_true,
        eq_false hne, liftResult, liftMail_viewMail]
  · intro h
    rw [replace_eq, replaceQueued.eq_def]
    simp only [eq_false h, not_false_eq_true, ↓reduceIte, liftResult]
  · intro hv hn
    have hvn : (viewMail s).notifying = true := hn
    rw [replace_eq, replaceQueued.eq_def]
    simp only [eq_true hv, not_true_eq_false, ↓reduceIte, hvn, liftResult]
  · intro hv hn hne
    have hvn : (viewMail s).notifying = false := hn
    rw [replace_eq, replaceQueued.eq_def]
    simp only [eq_true hv, not_true_eq_false, ↓reduceIte, hvn, Bool.false_eq_true]
    cases c with
    | Queued => exact absurd rfl hne
    | Unknown => rfl
    | Applied => rfl
  · intro hv hn rfl he
    have hvn : (viewMail s).notifying = false := hn
    have hev : (viewMail s).applied = (viewMail s).records := UScalar.val_eq_of_eq he
    rw [replace_eq, replaceQueued.eq_def]
    simp only [eq_true hv, not_true_eq_false, ↓reduceIte, hvn, Bool.false_eq_true, eq_true hev, liftResult]
  · have hv : ValidMailbox (viewMail ⟨7#u64, 3#u32, 2#u32, 32#u32, false⟩) := by decide
    have hne : (viewMail ⟨7#u64, 3#u32, 2#u32, 32#u32, false⟩).applied ≠
        (viewMail ⟨7#u64, 3#u32, 2#u32, 32#u32, false⟩).records := by decide
    have hvn : (viewMail ⟨7#u64, 3#u32, 2#u32, 32#u32, false⟩).notifying = false := rfl
    rw [replace_eq, replaceQueued.eq_def]
    simp only [eq_true hv, not_true_eq_false, ↓reduceIte, hvn, Bool.false_eq_true, eq_false hne,
      liftResult, liftMail_viewMail]
  · have hv : ¬ ValidMailbox (viewMail ⟨7#u64, 2#u32, 3#u32, 32#u32, true⟩) := by decide
    rw [replace_eq, replaceQueued.eq_def]
    simp only [eq_false hv, not_false_eq_true, ↓reduceIte, liftResult]
  · have hv : ValidMailbox (viewMail ⟨7#u64, 3#u32, 3#u32, 32#u32, true⟩) := by decide
    have hvn : (viewMail ⟨7#u64, 3#u32, 3#u32, 32#u32, true⟩).notifying = true := rfl
    rw [replace_eq, replaceQueued.eq_def]
    simp only [eq_true hv, not_true_eq_false, ↓reduceIte, hvn, liftResult]
  · have hv : ValidMailbox (viewMail ⟨7#u64, 3#u32, 3#u32, 32#u32, false⟩) := by decide
    have hvn : (viewMail ⟨7#u64, 3#u32, 3#u32, 32#u32, false⟩).notifying = false := rfl
    rw [replace_eq, replaceQueued.eq_def]
    simp only [eq_true hv, not_true_eq_false, ↓reduceIte, hvn, Bool.false_eq_true, liftResult]
  · have hv : ValidMailbox (viewMail ⟨7#u64, 3#u32, 3#u32, 32#u32, false⟩) := by decide
    have hvn : (viewMail ⟨7#u64, 3#u32, 3#u32, 32#u32, false⟩).notifying = false := rfl
    have he : (viewMail ⟨7#u64, 3#u32, 3#u32, 32#u32, false⟩).applied =
        (viewMail ⟨7#u64, 3#u32, 3#u32, 32#u32, false⟩).records := rfl
    rw [replace_eq, replaceQueued.eq_def]
    simp only [eq_true hv, not_true_eq_false, ↓reduceIte, hvn, Bool.false_eq_true, eq_true he, liftResult]

end Mail

section Guards
open GuardSpec

def clearGuard : State := ⟨.Open, .Open, .Idle, .Local, false, false, false⟩

theorem freeze_unfreeze_fence_roundtrip (s s₁ : State) :
    fence.freeze_session s = liftResult id (step s .Freeze) ∧
    fence.unfreeze_session s = liftResult id (step s .Unfreeze) ∧
    (s.frozen = true → fence.unfreeze_session s =
      ok (.Ok { s with fence := s.pre_freeze_fence, frozen := false })) ∧
    (s.frozen = false → fence.freeze_session s = ok (.Ok s₁) →
      s₁ = { s with pre_freeze_fence := s.fence, frozen := true } ∧
      fence.unfreeze_session s₁ = ok (.Ok { s with pre_freeze_fence := s.fence })) := by
  refine ⟨freeze s, thaw s, fun h => by simp [thaw, step, h, liftResult], ?_⟩
  intro h hf
  simp [freeze, step, h, liftResult] at hf
  subst s₁
  simp [thaw, step, h, liftResult]

theorem fence_delivery_safety (s : State) :
    fence.admit_delivery s = liftResult id (delivery s) ∧
    (fence.admit_delivery s = ok (.Ok ()) ↔ s.fence = .Open ∧ s.frozen = false ∧
      s.stop_requested = false ∧ s.security_stopped = false ∧ s.input_state = .Idle) ∧
    fence.admit_delivery clearGuard = ok (.Ok ()) ∧
    fence.admit_delivery ⟨.Held, .Unknown, .SecurityStop, .Locked, true, true, true⟩ =
      ok (.Err .SecurityStopped) ∧
    fence.admit_delivery { clearGuard with stop_requested := true, frozen := true } =
      ok (.Err .SessionStopped) ∧
    fence.admit_delivery { clearGuard with frozen := true, fence := .Unknown } =
      ok (.Err .SessionFrozen) ∧
    fence.admit_delivery { clearGuard with fence := .Unknown, input_state := .Draft } =
      ok (.Err .ReconciliationRequired) ∧
    fence.admit_delivery { clearGuard with fence := .Held, input_state := .Draft } =
      ok (.Err .FenceHeld) ∧
    fence.admit_delivery { clearGuard with input_state := .Draft } = ok (.Err .InputIneligible) := by
  refine ⟨delivery_eq s, ?_, ?_⟩
  · rw [delivery_eq]
    constructor
    · intro h
      obtain ⟨_, hd, _⟩ := lift_success h
      have ho := (delivery_ok_iff s).mp hd
      exact ⟨ho.2.2.2.1, ho.2.2.1, ho.2.1, ho.1, ho.2.2.2.2⟩
    · rintro ⟨hf, hfr, hst, hsec, hi⟩
      have hd : delivery s = .ok () := (delivery_ok_iff s).mpr ⟨hsec, hst, hfr, hf, hi⟩
      simp [hd, liftResult]
  · simp [delivery_eq, clearGuard, delivery, latched, liftResult]

-- Individual entry points, including the three total updates, use the same Rust result type.
def directCall (s : State) : GuardCmd → Rust State
  | .HoldFence => fence.hold_fence s
  | .ReleaseFence => fence.release_fence s
  | .MarkFenceUnknown => do let t ← fence.mark_fence_unknown s; ok (.Ok t)
  | .TriggerSecurityStop => do let t ← fence.trigger_security_stop s; ok (.Ok t)
  | .RequestStop => do let t ← fence.request_stop s; ok (.Ok t)
  | .SetInputState i => fence.set_input_state s i
  | .ReconcileInputState b n => fence.reconcile_input_state s b n
  | .ReconcileFence b n => fence.reconcile_fence s b n
  | .SetAccessMode m cap => fence.set_access_mode s m cap
  | .Freeze => fence.freeze_session s
  | .Unfreeze => fence.unfreeze_session s

theorem security_stop_and_locked_irreversible (s : State) (c : GuardCmd) (cs : List GuardCmd)
    (m cap : types.AccessMode) :
    fence.apply_guard_command s c = liftResult id (step s c) ∧
    fence.apply_guard_command s c = directCall s c ∧
    Latches s (stepTrace s cs) ∧
    (∀ e, fence.apply_guard_command s c = ok (.Err e) →
      stepTrace s (c :: cs) = stepTrace s cs) ∧
    fence.trigger_security_stop s = ok { s with input_state := .SecurityStop, security_stopped := true } ∧
    fence.set_access_mode s m cap = liftResult id (step s (.SetAccessMode m cap)) ∧
    ((s.access_mode = .Locked → m = .Locked) → rank m ≤ rank cap →
      ∃ t, fence.set_access_mode s m cap = ok (.Ok t) ∧ t = { s with access_mode := m }) ∧
    fence.set_access_mode { clearGuard with access_mode := .Locked } .Remote .Local =
      ok (.Err .LockedAccessImmutable) ∧
    fence.set_access_mode clearGuard .Remote .Local = ok (.Err .AccessExceedsGlobalCeiling) := by
  refine ⟨dispatch s c, by cases c <;> rfl, (trace s cs).1, ?_, rfl, access s m cap, ?_, ?_⟩
  · intro e h
    rw [dispatch] at h
    rw [stepTrace]
    cases hv : step s c <;> simp [hv, liftResult, retain] at h ⊢
  · intro locked le
    have h : ¬ (s.access_mode = .Locked ∧ m ≠ .Locked) := fun e => e.2 (locked e.1)
    simp [access, step, h, Nat.not_lt.mpr le, liftResult]
  · simp [access, step, rank, clearGuard, liftResult]

theorem input_state_reconcile_soundness (s : State) (i : types.InputState) (b : Bool)
    (n : Std.U32) (cs : List GuardCmd) :
    fence.set_input_state s i = liftResult id (step s (.SetInputState i)) ∧
    fence.reconcile_input_state s b n = liftResult id (step s (.ReconcileInputState b n)) ∧
    fence.reconcile_fence s b n = liftResult id (step s (.ReconcileFence b n)) ∧
    (¬ latched s → fence.set_input_state s .SecurityStop =
      ok (.Ok { s with input_state := .SecurityStop, security_stopped := true })) ∧
    (¬ latched s → s.stop_requested = false → s.frozen = false →
      ∃ t, fence.reconcile_fence s true 0#u32 = ok (.Ok t)) ∧
    (Reachable s → ValidGuard s ∧ ValidGuard (stepTrace s cs)) ∧
    (∀ c t, Reachable s → fence.apply_guard_command s c = ok (.Ok t) →
      Reachable t ∧ (s.fence = .Unknown → t.fence ≠ .Unknown → c = .ReconcileFence true 0#u32)) ∧
    (∀ t, Reachable s → resumeStopped s = some t → ¬ latched s ∧ Reachable t ∧ ValidGuard t) ∧
    Reachable clearGuard ∧
    Reachable { clearGuard with frozen := true, fence := .Held, pre_freeze_fence := .Held } ∧
    Reachable { clearGuard with frozen := true, fence := .Held, pre_freeze_fence := .Open } ∧
    Reachable { clearGuard with
      fence := .Unknown, pre_freeze_fence := .Unknown,
      security_stopped := true, input_state := .Unknown } ∧
    (Reachable { clearGuard with fence := .Unknown } ∧
      stepTrace { clearGuard with fence := .Unknown } [.ReconcileFence true 0#u32] = clearGuard ∧
      Reachable (stepTrace { clearGuard with fence := .Unknown } [.ReconcileFence true 0#u32])) := by
  have rClear : Reachable clearGuard := .initial _ (by simp [Fresh, clearGuard])
  have rHeld : Reachable { clearGuard with fence := .Held } :=
    .accepted (c := .HoldFence) rClear (by simp [step, writeFence, clearGuard])
  have rFrozenHeld : Reachable { clearGuard with
      frozen := true, fence := .Held, pre_freeze_fence := .Held } :=
    .accepted (c := .Freeze) rHeld (by simp [step, clearGuard])
  have rFrozenHeldStopped : Reachable { clearGuard with
      frozen := true, fence := .Held, pre_freeze_fence := .Held, stop_requested := true } :=
    .accepted (c := .RequestStop) rFrozenHeld (by simp [step, clearGuard])
  have rFrozenHeldOpen : Reachable { clearGuard with
      frozen := true, fence := .Held, pre_freeze_fence := .Open } :=
    .resumedStopped rFrozenHeldStopped (by simp [resumeStopped, latched, clearGuard])
  have rRestoredSec : Reachable { clearGuard with
      fence := .Unknown, pre_freeze_fence := .Unknown,
      security_stopped := true, input_state := .Unknown } :=
    .restored _ (by simp [Restored])
  have rUnknown : Reachable { clearGuard with fence := .Unknown } :=
    .accepted (c := .MarkFenceUnknown) rClear (by simp [step, writeFence, clearGuard])
  have hReconcile :
      stepTrace { clearGuard with fence := .Unknown } [.ReconcileFence true 0#u32] = clearGuard := by
    simp [stepTrace, step, reconcile, latched, retain, clearGuard]
  refine ⟨setInput s i, reconcileInput s b n, reconcileFence s b n, ?_, ?_,
    fun r => ⟨valid r, valid ((trace s cs).2 r)⟩, ?_, ?_,
    rClear, rFrozenHeld, rFrozenHeldOpen, rRestoredSec, ⟨rUnknown, hReconcile, hReconcile ▸ rClear⟩⟩
  · intro h; simp [setInput, step, h, liftResult]
  · intro h ht hf; simp [reconcileFence, step, reconcile, h, ht, hf, liftResult]
  · intro c t r he
    rw [dispatch] at he
    obtain ⟨u, hu, rfl⟩ := lift_success he
    exact ⟨.accepted r hu, (transition hu).2.2 (valid r)⟩
  · intro t r hr
    exact ⟨(resumed_valid hr).1, .resumedStopped r hr, (resumed_valid hr).2⟩

theorem fence_guard_predicates_and_transitions_soundness (s : State) (f : types.Fence) :
    fence.check_not_security_stopped s =
      (if latched s then ok (.Err .SecurityStopped) else ok (.Ok ())) ∧
    fence.check_not_stop_requested s =
      (if s.stop_requested then ok (.Err .SessionStopped) else ok (.Ok ())) ∧
    fence.check_not_frozen s = (if s.frozen then ok (.Err .SessionFrozen) else ok (.Ok ())) ∧
    fence.check_fence_open f = (match f with
      | .Open => ok (.Ok ())
      | .Held => ok (.Err .FenceHeld)
      | .Unknown => ok (.Err .ReconciliationRequired)) ∧
    fence.hold_fence s = liftResult id (step s .HoldFence) ∧
    fence.release_fence s = liftResult id (step s .ReleaseFence) ∧
    fence.mark_fence_unknown s = ok (writeFence s .Unknown) ∧
    fence.request_stop s = ok { s with stop_requested := true } := by
  exact ⟨security s, rfl, rfl, by cases f <;> rfl, hold s, release s, markUnknown s, rfl⟩

theorem access_rank_total_order_soundness :
    types.access_rank .Locked = ok 1#u8 ∧ types.access_rank .Local = ok 2#u8 ∧
    types.access_rank .Remote = ok 3#u8 := ⟨rfl, rfl, rfl⟩

end Guards

section Goals
open GoalSpec

theorem goal_active_guard_soundness (st : types.GoalState) :
    goal.check_goal_active st =
      (if st = .Active then ok (.Ok ()) else ok (.Err .GoalNotActive)) ∧
    (goal.check_goal_active st = ok (.Ok ()) ↔ st = .Active) := by
  exact ⟨active st, by cases st <;> simp [goal.check_goal_active]⟩

-- HS-FCORE-027 uses an inclusive grace boundary.
theorem quiescence_guard_soundness (p : goal.QuiescenceProbe) (d : Std.U64)
    (g : goal.GoalChainState) :
    goal.is_truly_quiescent p d = ok (decide (Quiet p d.val)) ∧
    (goal.is_truly_quiescent p d = ok true ↔ p.input_state = .Idle ∧
      p.background_work.val = 0 ∧ p.frozen = false ∧ d.val ≤ p.elapsed_idle_ms.val) ∧
    (g.state = .Active → goal.is_truly_quiescent p g.grace_ms = ok false →
      goal.goal_nudge g p = ok (.Err .NotQuiescent)) := by
  refine ⟨quiet p d, ?_, ?_⟩
  · simp [quiet, Quiet, UScalar.eq_equiv]
  · intro a h
    have hnq : ¬ Quiet p g.grace_ms.val := by
      rw [quiet, Result.ok.injEq, decide_eq_false_iff_not] at h
      exact h
    simp [nudge_eq, step, viewGoal, a, eq_false hnq, liftResult]

def malformed : goal.GoalChainState := ⟨.Active, 1#u32, 1#u32, 1#u32, 1#u32, 1#u64⟩
def idleProbe : goal.QuiescenceProbe := ⟨.Idle, 0#u32, false, 1#u64⟩

theorem goal_chain_progress_and_termination (g g₀ : goal.GoalChainState) (b : Bool)
    (p : goal.QuiescenceProbe) (n m : Std.U32) (d : Std.U64) (cs : List Op) :
    goal.goal_set n m d = liftResult liftGoal (start n.val m.val d.val) ∧
    goal.goal_advance g b = liftResult liftStep (step (viewGoal g) (.advance b)) ∧
    goal.goal_nudge g p = liftResult liftStep (step (viewGoal g) (.nudge p)) ∧
    (goal.goal_advance g b = ok (.Err .InvalidGoalSpec) ↔
      g.state = .Active ∧ b = true ∧ g.step_count.val ≤ g.current_index.val) ∧
    (goal.goal_nudge g p = ok (.Err .InvalidGoalSpec) ↔
      g.state = .Active ∧ Quiet p g.grace_ms.val ∧ g.max_nudges.val ≤ g.nudges_sent.val) ∧
    (g.state = .Active → ValidGoalChain (viewGoal g) →
      (∃ o, goal.goal_advance g true = ok (.Ok o)) ∧
      (Quiet p g.grace_ms.val → ∃ o, goal.goal_nudge g p = ok (.Ok o))) ∧
    (∀ o, (goal.goal_advance g b = ok (.Ok o) ∨ goal.goal_nudge g p = ok (.Ok o)) →
      ValidGoalChain (viewGoal g) →
      ValidGoalChain (viewGoal o.state) ∧ rank (viewGoal o.state) < rank (viewGoal g) ∧
      o.state.step_count = g.step_count ∧ o.state.max_nudges = g.max_nudges ∧
      o.state.grace_ms = g.grace_ms) ∧
    (goal.goal_set n m d = ok (.Ok g₀) →
      ValidGoalChain (viewGoal g₀) ∧ ValidGoalChain (stepTrace (viewGoal g₀) cs).1 ∧
      (stepTrace (viewGoal g₀) cs).2 ≤ rank (viewGoal g₀) ∧
      (rank (viewGoal g₀) ≤ (stepTrace (viewGoal g₀) cs).2 → Terminal (stepTrace (viewGoal g₀) cs).1)) ∧
    (∀ c e, step (viewGoal g) c = .error e → stepTrace (viewGoal g) (c :: cs) = stepTrace (viewGoal g) cs) ∧
    goal.goal_advance malformed false = ok (.Err .GoalPredicateUnmet) ∧
    goal.goal_advance malformed true = ok (.Err .InvalidGoalSpec) ∧
    goal.goal_nudge malformed { idleProbe with frozen := true } = ok (.Err .NotQuiescent) ∧
    goal.goal_nudge malformed idleProbe = ok (.Err .InvalidGoalSpec) := by
  refine ⟨start_eq n m d, advance_eq g b, nudge_eq g p, ?_, ?_, ?_, ?_, ?_,
    fun _ _ h => refusal h cs, ?_⟩
  · simp only [advance_eq, step, viewGoal]
    split_ifs <;> simp [liftResult] <;> grind
  · simp only [nudge_eq, step, viewGoal]
    split_ifs <;> simp [liftResult] <;> grind
  · intro a v
    obtain ⟨hi, hn⟩ := v.2.2.2 a
    simp only [viewGoal] at hi hn
    constructor
    · by_cases next : g.current_index.val + 1 < g.step_count.val <;>
        simp [advance_eq, step, viewGoal, a, hi, next, liftResult]
    · intro quietEnough
      by_cases next : g.nudges_sent.val + 1 < g.max_nudges.val <;>
        simp [nudge_eq, step, viewGoal, a, quietEnough, hn, next, liftResult]
  · intro o ho v
    have he : ∃ c, step (viewGoal g) c = .ok (viewGoal o.state, o.action) := by
      rw [advance_eq, nudge_eq] at ho
      exact ho.elim (fun h => ⟨_, goal_view h⟩) (fun h => ⟨_, goal_view h⟩)
    obtain ⟨c, hc⟩ := he
    obtain ⟨vt, lt, _, a, l, gr⟩ := decreases v hc
    exact ⟨vt, lt, UScalar.eq_of_val_eq a, UScalar.eq_of_val_eq l, UScalar.eq_of_val_eq gr⟩
  · intro h
    exact ⟨(started (start_view h)).1, termination (start_view h) cs⟩
  · simp [advance_eq, nudge_eq, step, viewGoal, Quiet, malformed, idleProbe, liftResult]

end Goals

section Interactive
open interactive InteractiveSpec

def sample (i : types.InputState) : InteractiveProbe :=
  ⟨{ clearGuard with input_state := i }, some 180000#u64, 0#u32, .Auto, false, true,
    true, true, .AbsentOrExpired, .StableReady⟩

private theorem starved_samples :
    interactive.decide_interactive (sample .Idle) = ok ⟨.DeliverNow, .Starved⟩ ∧
    interactive.decide_interactive (sample .Busy) = ok ⟨.SelfHealIdleAndDeliver, .Starved⟩ ∧
    interactive.decide_interactive (sample .Draft) = ok ⟨.Hold, .Starved⟩ ∧
    interactive.decide_interactive { sample .Idle with delivery_policy := .WaitOnly } = ok ⟨.Hold, .Starved⟩ ∧
    interactive.decide_interactive { sample .Busy with delivery_policy := .WaitOnly } = ok ⟨.Hold, .Starved⟩ := by
  simp [interactive_eq, InteractiveSpec.decide, Direct, Healing, Eligible, Ready, sample,
    clearGuard, queueHealth]

theorem interactive_decision_totality_and_exact_admission (p : InteractiveProbe) :
    interactive.decide_interactive p = ok ⟨InteractiveSpec.decide p, queueHealth p.oldest_pending_age_ms⟩ ∧
    (∃ d, interactive.decide_interactive p = ok d) ∧
    (∀ d, interactive.decide_interactive p = ok d →
      (d.action = .DeliverNow ↔ Direct p) ∧
      (d.action = .SelfHealIdleAndDeliver ↔ Healing p) ∧
      (d.action = .Hold ↔ ¬ Direct p ∧ ¬ Healing p)) ∧
    interactive.decide_interactive (sample .Idle) = ok ⟨.DeliverNow, .Starved⟩ ∧
    interactive.decide_interactive (sample .Busy) = ok ⟨.SelfHealIdleAndDeliver, .Starved⟩ ∧
    interactive.decide_interactive (sample .Draft) = ok ⟨.Hold, .Starved⟩ ∧
    interactive.decide_interactive { sample .Idle with delivery_policy := .WaitOnly } = ok ⟨.Hold, .Starved⟩ ∧
    interactive.decide_interactive { sample .Busy with delivery_policy := .WaitOnly } = ok ⟨.Hold, .Starved⟩ := by
  refine ⟨interactive_eq p, ⟨_, interactive_eq p⟩, ?_, starved_samples⟩
  intro d h
  rw [interactive_eq, Result.ok.injEq] at h
  subst d
  exact partition p

def Blocked (p : InteractiveProbe) : Prop :=
  p.guard.security_stopped = true ∨ p.guard.input_state = .SecurityStop ∨
  p.guard.stop_requested = true ∨ p.guard.frozen = true ∨
  p.guard.fence = .Held ∨ p.guard.fence = .Unknown ∨ p.attach_input_cooling_down = true ∨
  p.delivery_policy = .WaitOnly ∨ p.wait_subscribers ≠ 0#u32 ∨
  p.host_available = false ∨ p.claim_available = false ∨ p.eligible_batch_due = false ∨
  p.guard.input_state = .Draft ∨ p.guard.input_state = .Approval ∨ p.guard.input_state = .Unknown

theorem interactive_guard_refusal_and_non_heal_safety (g : GuardSpec.State) (p : InteractiveProbe) :
    interactive.heal_busy_to_idle g = liftResult id (healBusy g) ∧
    (GuardSpec.latched g → interactive.heal_busy_to_idle g = ok (.Err .SecurityStopped)) ∧
    (¬ GuardSpec.latched g → g.input_state ≠ .Busy →
      interactive.heal_busy_to_idle g = ok (.Err .InputIneligible)) ∧
    (∀ t, interactive.heal_busy_to_idle g = ok (.Ok t) ↔
      g.input_state = .Busy ∧ g.fence = .Open ∧ g.security_stopped = false ∧
      g.stop_requested = false ∧ g.frozen = false ∧ t = { g with input_state := .Idle }) ∧
    (Blocked p → interactive.decide_interactive p = ok ⟨.Hold, queueHealth p.oldest_pending_age_ms⟩) ∧
    interactive.heal_busy_to_idle { clearGuard with input_state := .Draft, stop_requested := true } =
      ok (.Err .InputIneligible) ∧
    interactive.heal_busy_to_idle { clearGuard with input_state := .SecurityStop } = ok (.Err .SecurityStopped) ∧
    interactive.heal_busy_to_idle { clearGuard with security_stopped := true } = ok (.Err .SecurityStopped) := by
  refine ⟨heal g, ?_, ?_, ?_, ?_, ?_⟩
  · intro h; simp [heal, healBusy, h, liftResult]
  · intro h b; simp [heal, healBusy, h, b, liftResult]
  · intro t
    rw [heal, healBusy]
    unfold GuardSpec.latched
    cases g.security_stopped <;> cases g.input_state <;> cases g.stop_requested <;>
      cases g.frozen <;> cases g.fence <;> simp [liftResult, eq_comm]
  · intro h
    have hh : InteractiveSpec.decide p = .Hold := by
      apply (partition p).2.2.mpr
      unfold Direct Healing Eligible Ready
      unfold Blocked at h
      grind
    rw [interactive_eq, hh]
  · simp [heal, healBusy, clearGuard, GuardSpec.latched, liftResult]

theorem queue_health_exact_thresholds_and_starvation_orthogonality
    (p : InteractiveProbe) (age : Option Std.U64) (x y : Std.U64) :
    interactive.classify_queue_health age = ok (queueHealth age) ∧
    (interactive.classify_queue_health age = ok .Starved ↔ ∃ a, age = some a ∧ 180000 ≤ a.val) ∧
    (interactive.classify_queue_health age = ok .Warning ↔ ∃ a, age = some a ∧ 60000 ≤ a.val ∧ a.val < 180000) ∧
    (interactive.classify_queue_health age = ok .Clear ↔ age = none ∨ ∃ a, age = some a ∧ a.val < 60000) ∧
    (x.val ≤ y.val → severity (queueHealth (some x)) ≤ severity (queueHealth (some y))) ∧
    interactive.decide_interactive p = ok ⟨InteractiveSpec.decide p, queueHealth p.oldest_pending_age_ms⟩ ∧
    (InteractiveSpec.decide { p with oldest_pending_age_ms := some x } =
      InteractiveSpec.decide { p with oldest_pending_age_ms := some y }) ∧
    interactive.decide_interactive (sample .Idle) = ok ⟨.DeliverNow, .Starved⟩ ∧
    interactive.decide_interactive (sample .Busy) = ok ⟨.SelfHealIdleAndDeliver, .Starved⟩ ∧
    interactive.decide_interactive (sample .Draft) = ok ⟨.Hold, .Starved⟩ ∧
    interactive.decide_interactive { sample .Idle with delivery_policy := .WaitOnly } = ok ⟨.Hold, .Starved⟩ ∧
    interactive.decide_interactive { sample .Busy with delivery_policy := .WaitOnly } = ok ⟨.Hold, .Starved⟩ := by
  refine ⟨health age, ?_, ?_, ?_, monotone x y, interactive_eq p, ?_, starved_samples⟩
  · cases age <;> simp [health, queueHealth]; grind
  · cases age <;> simp [health, queueHealth]; grind
  · cases age <;> simp [health, queueHealth]; grind
  · simp [InteractiveSpec.decide, Direct, Healing, Eligible, Ready]

theorem starvation_episode_dedup_and_bounded_visibility
    (s : StarvationEpisode) (q : QueueHealth) (qs : List QueueHealth) (id : Std.U64) (n : Nat) :
    interactive.step_starvation_episode s q = ok ⟨(stepStarvation s q).1, (stepStarvation s q).2⟩ ∧
    (episodeId s).val ≤ (episodeId (stepStarvationTrace s qs).1).val ∧
    (episodeId s = types.MAX_U64 → episodeId (stepStarvationTrace s qs).1 = types.MAX_U64) ∧
    (q ≠ .Starved → (episodeId s).val < types.MAX_U64.val →
      (episodeId (stepStarvationTrace s [q, .Starved]).1).val = (episodeId s).val + 1) ∧
    (stepStarvationTrace (.Inactive id) (List.replicate (n + 1) .Starved)).2 =
      .PersistAndEscalate :: List.replicate n .PersistFinding ∧
    (stepStarvationTrace (.ActiveEscalated id) (List.replicate (n + 1) .Starved)).2 =
      .PersistFinding :: List.replicate n .PersistFinding ∧
    interactive.step_starvation_episode (.ActiveUnescalated id) .Starved =
      ok ⟨.ActiveEscalated id, .PersistAndEscalate⟩ ∧
    interactive.step_starvation_episode (.Inactive types.MAX_U64) .Starved =
      ok ⟨.ActiveEscalated types.MAX_U64, .PersistAndEscalate⟩ ∧
    (q ≠ .Starved →
      interactive.step_starvation_episode (.Inactive id) q = ok ⟨.Inactive id, .None⟩ ∧
      interactive.step_starvation_episode (.ActiveUnescalated id) q = ok ⟨.Inactive id, .ClearFinding⟩ ∧
      interactive.step_starvation_episode (.ActiveEscalated id) q = ok ⟨.Inactive id, .ClearFinding⟩) := by
  refine ⟨starvation s q, idTrace s qs, saturated s qs, recovery s q,
    dedup (.Inactive id) (n + 1), dedup (.ActiveEscalated id) (n + 1),
    starvation _ _, ?_, ?_⟩
  · simp [interactive.step_starvation_episode]
  · intro h; cases q <;> first | contradiction | exact ⟨rfl, rfl, rfl⟩

end Interactive

section Hooks

def Fires (h : hooks.WakeHookState) (bit : Std.U32) (key : Std.U64) (fr en : Bool) : Prop :=
  fr = false ∧ en = true ∧ (h.event_mask &&& bit) ≠ 0#u32 ∧ h.last_trigger_key ≠ some key

private theorem wake_eval (h : hooks.WakeHookState) (bit : Std.U32) (key : Std.U64) (fr en : Bool) :
    hooks.evaluate_wake_hook h bit key fr en =
      (if fr = false ∧ en = true ∧ (h.event_mask &&& bit) ≠ 0#u32 ∧ h.last_trigger_key ≠ some key
       then ok .Fire else ok .Skip) := by
  cases fr <;> cases en <;> by_cases hm : (h.event_mask &&& bit) = 0#u32 <;>
    cases hl : h.last_trigger_key <;> simp [hooks.evaluate_wake_hook, hooks.is_duplicate_trigger,
      lift, hl, hm]
  split_ifs <;> simp_all [UScalar.eq_equiv]

theorem wakehook_dedup_and_once_safety (h : hooks.WakeHookState) (bit : Std.U32)
    (key : Std.U64) (fr en : Bool) :
    (∃ w, hooks.evaluate_wake_hook h bit key fr en = ok w) ∧
    (hooks.evaluate_wake_hook h bit key fr en = ok .Fire ↔ Fires h bit key fr en) ∧
    (hooks.evaluate_wake_hook h bit key fr en = ok .Skip ↔ ¬ Fires h bit key fr en) ∧
    hooks.settle_wake_hook h key .Failed = ok ⟨h, false⟩ ∧
    (∃ z, hooks.settle_wake_hook h key .Delivered =
        ok ⟨{ h with fired_count := z, last_trigger_key := some key }, h.once⟩ ∧
      (h.fired_count = types.MAX_U32 → z = types.MAX_U32) ∧
      (h.fired_count ≠ types.MAX_U32 → z.val = h.fired_count.val + 1) ∧
      hooks.evaluate_wake_hook { h with fired_count := z, last_trigger_key := some key }
        bit key fr en = ok .Skip) ∧
    ((h.event_mask &&& bit) ≠ 0#u32 →
      hooks.evaluate_wake_hook { h with last_trigger_key := none } bit 0#u64 false true = ok .Fire ∧
      hooks.evaluate_wake_hook { h with last_trigger_key := some 0#u64 } bit 0#u64 false true = ok .Skip ∧
      (h.last_trigger_key ≠ some key → hooks.evaluate_wake_hook h bit key false true = ok .Fire)) := by
  obtain ⟨z, hz, sat, inc⟩ := sat_inc_spec h.fired_count
  refine ⟨?_, ?_, ?_, rfl, ⟨z, ?_, sat, inc, ?_⟩, ?_⟩
  · rw [wake_eval]; split <;> exact ⟨_, rfl⟩
  · rw [wake_eval]; unfold Fires; split_ifs <;> simp_all
  · rw [wake_eval]; unfold Fires; split_ifs <;> simp_all
  · simp [hooks.settle_wake_hook, hz]
  · simp [wake_eval]
  · intro hm
    refine ⟨?_, ?_, ?_⟩
    · simp [wake_eval, hm]
    · simp [wake_eval]
    · intro fresh; simp [wake_eval, hm, fresh]

end Hooks

section Reminders
private theorem compute_next_fire_overflow {now secs : Std.U64}
    (hov : types.MAX_U64.val < now.val + secs.val * 1000) :
    reminders.compute_next_fire_ms now secs =
      ok (core.result.Result.Err types.CoreError.TimestampOverflow) := by
  unfold reminders.compute_next_fire_ms
  rw [max_u64_val] at hov
  by_cases hs : secs > types.MAX_REMINDER_SECS
  · simp [reminders.check_secs_convertible, hs, try_branch_err, from_residual_err]
  · have hsv : secs.val ≤ 18446744073709551 := by
      simp only [gt_iff_lt, UScalar.lt_equiv, not_lt] at hs
      rw [max_reminder_secs_val] at hs
      exact hs
    have hmb : secs.val * types.MS_PER_SEC.val ≤ UScalar.max UScalarTy.U64 := by
      rw [ms_per_sec_val, UScalar.max]
      simp [UScalarTy.numBits]
      omega
    obtain ⟨d, hd, hdv⟩ := umul_exists secs types.MS_PER_SEC hmb
    rw [ms_per_sec_val] at hdv
    have hsb : d.val ≤ types.MAX_U64.val := by
      rw [max_u64_val, hdv]; omega
    obtain ⟨i, hi, hiv⟩ := usub_exists types.MAX_U64 d hsb
    rw [max_u64_val] at hiv
    have hgt : i.val < now.val := by
      rw [hiv, hdv]
      omega
    simp [reminders.check_secs_convertible, hs, hd, reminders.check_add_room, hi, hgt,
      try_branch_ok, try_branch_err, from_residual_err]

private theorem compute_next_fire_exists {now secs : Std.U64}
    (hno : now.val + secs.val * 1000 ≤ types.MAX_U64.val) :
    ∃ v, reminders.compute_next_fire_ms now secs = ok (core.result.Result.Ok v) ∧
      v.val = now.val + secs.val * 1000 := by
  have hmax_r := max_reminder_secs_val
  have hmax_64 := max_u64_val
  have hms := ms_per_sec_val
  have hle_rem : secs.val ≤ types.MAX_REMINDER_SECS.val := by omega
  have hng_rem : ¬ (secs > types.MAX_REMINDER_SECS) := by simp; omega
  have hmul_b : secs.val * types.MS_PER_SEC.val ≤ UScalar.max UScalarTy.U64 := by
    rw [hms, UScalar.max]; simp [UScalarTy.numBits]; omega
  obtain ⟨delta, hdelta, hdv⟩ := umul_exists secs types.MS_PER_SEC hmul_b
  rw [hms] at hdv
  have hsub_b : delta.val ≤ types.MAX_U64.val := by rw [hmax_64, hdv]; omega
  obtain ⟨rem, hrem, hremv⟩ := usub_exists types.MAX_U64 delta hsub_b
  rw [hmax_64] at hremv
  have hng_add : ¬ (rem.val < now.val) := by rw [hremv, hdv]; omega
  have hadd_b : now.val + delta.val < 2 ^ UScalarTy.U64.numBits := by
    simp [UScalarTy.numBits]; omega
  obtain ⟨nxt, hnxt, hnxtv⟩ := uadd_exists now delta hadd_b
  refine ⟨nxt, ?_, ?_⟩
  · simp [reminders.compute_next_fire_ms, reminders.check_secs_convertible, hng_rem,
      hdelta, reminders.check_add_room, hrem, hng_add, hnxt, try_branch_ok]
  · rw [hnxtv, hdv]

private theorem deadline (now secs : Std.U64) :
    reminders.compute_next_fire_ms now secs =
      (if types.MAX_U64.val < now.val + secs.val * 1000 then ok (.Err .TimestampOverflow)
       else ok (.Ok (pack (now.val + secs.val * 1000)))) := by
  split
  · exact compute_next_fire_overflow (by assumption)
  · rename_i h
    obtain ⟨t, ht, hv⟩ := compute_next_fire_exists (Nat.le_of_not_lt h)
    rw [← hv, pack_self, ht]

abbrev Timed (r : reminders.ReminderState) := 0 < r.every_secs.val ∨ 0 < r.after_secs.val

private theorem timed_eq (r : reminders.ReminderState) :
    reminders.is_timed_reminder r = ok (decide (Timed r)) := by
  by_cases h : 0 < r.every_secs.val <;> simp [reminders.is_timed_reminder, Timed, h]

abbrev Schedule (r : reminders.ReminderState) :=
  r.every_secs.val ≤ types.MAX_REMINDER_SECS.val ∧
  r.after_secs.val ≤ types.MAX_REMINDER_SECS.val ∧
  (Timed r ↔ r.trigger_event_bit = 0#u32) ∧ (r.trigger_event_bit &&& types.WAKE_UNDEFINED_BITS) = 0#u32

private theorem validation (r : reminders.ReminderState) :
    reminders.validate_reminder_schedule r =
      (if Schedule r then ok (.Ok ()) else ok (.Err .InvalidReminderSchedule)) := by
  have event : reminders.is_event_reminder r = ok (decide (r.trigger_event_bit ≠ 0#u32)) := by
    by_cases he : r.trigger_event_bit = 0#u32 <;> simp [reminders.is_event_reminder, he]
  have kind : reminders.check_trigger_kind r =
      (if (Timed r ↔ r.trigger_event_bit = 0#u32) ∧
          (r.trigger_event_bit &&& types.WAKE_UNDEFINED_BITS) = 0#u32
       then ok (.Ok ()) else ok (.Err .InvalidReminderSchedule)) := by
    rw [reminders.check_trigger_kind, timed_eq, event]
    by_cases ht : Timed r <;> by_cases he : r.trigger_event_bit = 0#u32 <;>
      by_cases hm : (r.trigger_event_bit &&& types.WAKE_UNDEFINED_BITS) = 0#u32 <;>
      simp_all [lift]
  by_cases he : types.MAX_REMINDER_SECS.val < r.every_secs.val <;>
    by_cases ha : types.MAX_REMINDER_SECS.val < r.after_secs.val <;>
      simp [reminders.validate_reminder_schedule, reminders.check_secs_in_range, he, ha,
        try_branch_ok, try_branch_err, from_residual_err, kind, Schedule]
  grind

def delay (r : reminders.ReminderState) : Std.U64 :=
  if 0 < r.after_secs.val then r.after_secs else r.every_secs

theorem reminder_schedule_validation_and_arm_soundness (r : reminders.ReminderState) (now : Std.U64) :
    reminders.is_timed_reminder r = ok (decide (Timed r)) ∧
    (reminders.validate_reminder_schedule r = ok (.Ok ()) ↔ Schedule r) ∧
    (reminders.validate_reminder_schedule r = ok (.Err .InvalidReminderSchedule) ↔ ¬ Schedule r) ∧
    (¬ Schedule r → reminders.arm_reminder r now = ok (.Err .InvalidReminderSchedule)) ∧
    reminders.arm_reminder r now =
      (if ¬ Schedule r then ok (.Err .InvalidReminderSchedule)
       else if ¬ Timed r then ok (.Ok r)
       else if types.MAX_U64.val < now.val + (delay r).val * 1000 then ok (.Err .TimestampOverflow)
       else ok (.Ok { r with next_fire_ms := pack (now.val + (delay r).val * 1000) })) ∧
    reminders.arm_reminder { r with after_secs := 1#u64, trigger_event_bit := 1#u32 }
      types.MAX_U64 = ok (.Err .InvalidReminderSchedule) := by
  have invalid (s : reminders.ReminderState) (n : Std.U64) (h : ¬ Schedule s) :
      reminders.arm_reminder s n = ok (.Err .InvalidReminderSchedule) := by
    simp [reminders.arm_reminder, validation, h, try_branch_err, from_residual_err]
  refine ⟨timed_eq r, ?_, ?_, invalid r now, ?_, ?_⟩
  · rw [validation]
    split_ifs with hs
    · exact ⟨fun _ => hs, fun _ => rfl⟩
    · exact ⟨(fun h => by simp at h), fun h => absurd h hs⟩
  · rw [validation]
    split_ifs with hs
    · exact ⟨(fun h => by simp at h), fun h => absurd hs h⟩
    · exact ⟨fun _ => hs, fun _ => rfl⟩
  · by_cases h : Schedule r
    · have hbit : r.trigger_event_bit = 0#u32 ↔ Timed r := h.2.2.1.symm
      by_cases ht : Timed r
      · have hzero : r.trigger_event_bit = 0#u32 := hbit.mpr ht
        by_cases ha : 0 < r.after_secs.val <;>
          simp [reminders.arm_reminder, validation, eq_true h, timed_eq, eq_true ht, hzero,
            ha, delay, try_branch_ok, deadline] <;>
          split_ifs <;> simp [try_branch_ok, try_branch_err, from_residual_err]
      · simp [reminders.arm_reminder, validation, eq_true h, timed_eq, eq_false ht,
          try_branch_ok]
    · simp [eq_false h, invalid r now h]
  · apply invalid
    simp [Schedule, Timed, UScalar.eq_equiv]

abbrev Gates (r : reminders.ReminderState) (fr en : Bool) :=
  r.enabled = true ∧ fr = false ∧ en = true

private theorem gates_eq (r : reminders.ReminderState) (fr en : Bool) :
    reminders.reminder_gates_open r fr en = ok (decide (Gates r fr en)) := by
  unfold reminders.reminder_gates_open Gates
  cases r.enabled <;> cases fr <;> cases en <;> simp

def fired (r : reminders.ReminderState) (n : Std.U32) (due : Std.U64) (remove : Bool) :
    reminders.ReminderSettleOutcome := ⟨{ r with fired_count := n, next_fire_ms := due }, remove⟩

theorem reminder_due_and_retention_soundness (r : reminders.ReminderState) (now : Std.U64)
    (bit : Std.U32) (fr en : Bool) :
    reminders.evaluate_reminder_time r now fr en =
      (if Gates r fr en ∧ Timed r ∧ r.next_fire_ms.val ≤ now.val then ok .Fire else ok .Skip) ∧
    reminders.evaluate_reminder_event r bit fr en =
      (if Gates r fr en ∧ (r.trigger_event_bit &&& bit) ≠ 0#u32 then ok .Fire else ok .Skip) ∧
    reminders.settle_reminder r now .Failed = ok (.Ok ⟨r, false⟩) ∧
    (∃ n, (r.fired_count = types.MAX_U32 → n = types.MAX_U32) ∧
      (r.fired_count ≠ types.MAX_U32 → n.val = r.fired_count.val + 1) ∧
      reminders.settle_reminder r now .Delivered =
        (if r.once then ok (.Ok (fired r n r.next_fire_ms true))
         else if 0 < r.every_secs.val then
           if types.MAX_U64.val < now.val + r.every_secs.val * 1000 then ok (.Err .TimestampOverflow)
           else ok (.Ok (fired r n (pack (now.val + r.every_secs.val * 1000)) false))
         else ok (.Ok (fired r n r.next_fire_ms (decide (r.trigger_event_bit = 0#u32))))) ∧
      (0 < r.after_secs.val → r.every_secs.val = 0 → r.trigger_event_bit = 0#u32 →
        reminders.settle_reminder r now .Delivered = ok (.Ok (fired r n r.next_fire_ms true))) ∧
      reminders.settle_reminder { r with once := true, every_secs := 1#u64 } types.MAX_U64 .Delivered =
        ok (.Ok (fired { r with once := true, every_secs := 1#u64 } n r.next_fire_ms true))) ∧
    reminders.settle_reminder { r with once := false, every_secs := 1#u64 } types.MAX_U64 .Failed =
      ok (.Ok ⟨{ r with once := false, every_secs := 1#u64 }, false⟩) := by
  obtain ⟨n, hn, sat, inc⟩ := sat_inc_spec r.fired_count
  refine ⟨?_, ?_, rfl, ⟨n, sat, inc, ?_, ?_, ?_⟩, rfl⟩
  · by_cases hg : Gates r fr en <;> by_cases ht : Timed r <;>
      simp [reminders.evaluate_reminder_time, gates_eq, timed_eq, hg, ht]
  · by_cases hg : Gates r fr en <;> by_cases hb : (r.trigger_event_bit &&& bit) = 0#u32 <;>
      simp [reminders.evaluate_reminder_event, gates_eq, hg, hb, lift]
  · cases ho : r.once <;> by_cases hp : 0 < r.every_secs.val <;>
      by_cases he : r.trigger_event_bit = 0#u32 <;>
      by_cases ov : types.MAX_U64.val < now.val + r.every_secs.val * 1000 <;>
      simp [reminders.settle_reminder, reminders.settle_delivered, reminders.with_fired,
        reminders.is_event_reminder, hn, ho, hp, he, fired, deadline, ov, try_branch_ok,
        try_branch_err, from_residual_err]
  · intro _ he hb
    cases ho : r.once <;> simp [reminders.settle_reminder, reminders.settle_delivered,
      reminders.with_fired, reminders.is_event_reminder, hn, ho, he, hb, fired]
  · simp [reminders.settle_reminder, reminders.settle_delivered, reminders.with_fired, hn, fired]

end Reminders
end SanctuaryCore.Proofs
