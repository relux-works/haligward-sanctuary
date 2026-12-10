import SanctuaryCore.SanctuaryCore

open Aeneas Aeneas.Std Result sanctuary_core

namespace SanctuaryCore.Proofs

/-! ## Core combinator lemmas for Aeneas `Result` and Rust `?` -/

private theorem result_bind_eq_ok {α β : Type} {r : Result α} {k : α → Result β} {y : β}
    (h : (do let x ← r; k x) = ok y) : ∃ x, r = ok x ∧ k x = ok y := by
  cases r with
  | ret x => exact ⟨x, rfl, by simpa using h⟩
  | vis e cont => simp at h
  | div => simp at h

private theorem try_branch_ok {α β : Type} (a : α) :
    core.result.Result.Insts.CoreOpsTry.branch (E := β) (core.result.Result.Ok a) =
      ok (core.ops.control_flow.ControlFlow.Continue a) := by
  rfl

private theorem try_branch_err {α β : Type} (e : β) :
    core.result.Result.Insts.CoreOpsTry.branch (T := α) (core.result.Result.Err e) =
      ok (core.ops.control_flow.ControlFlow.Break (core.result.Result.Err e)) := by
  rfl

private theorem from_residual_err {α β : Type} (e : β) :
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
      α (core.convert.FromSame β) (core.result.Result.Err e) =
      ok (core.result.Result.Err e) := by
  simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]

/-! ## Scalar arithmetic lemmas (U32 / U64) -/

private theorem max_u64_val : types.MAX_U64.val = 18446744073709551615 := by
  unfold types.MAX_U64; decide

private theorem max_u32_val : types.MAX_U32.val = 4294967295 := by
  unfold types.MAX_U32; decide

private theorem max_reminder_secs_val : types.MAX_REMINDER_SECS.val = 18446744073709551 := by
  unfold types.MAX_REMINDER_SECS; decide

private theorem ms_per_sec_val : types.MS_PER_SEC.val = 1000 := by
  unfold types.MS_PER_SEC; decide

private theorem u32_one_val : (1#u32 : Std.U32).val = 1 := by decide

private theorem u64_one_val : (1#u64 : Std.U64).val = 1 := by decide

private theorem u32_zero_val : (0#u32 : Std.U32).val = 0 := by decide

private theorem uadd_ok_val {ty} {x y z : UScalar ty} (h : x + y = ok z) :
    z.val = x.val + y.val := by
  have he := UScalar.add_equiv x y
  rw [h, Result.match.ok] at he
  exact he.2.1

private theorem usub_ok_val {ty} {x y z : UScalar ty} (h : x - y = ok z) :
    z.val = x.val - y.val ∧ y.val ≤ x.val := by
  have he := UScalar.sub_equiv x y
  rw [h, Result.match.ok] at he
  refine ⟨?_, he.1⟩
  omega

private theorem umul_ok_val {ty} {x y z : UScalar ty} (h : x * y = ok z) :
    z.val = x.val * y.val := by
  have he := UScalar.mul_equiv x y
  have hm : UScalar.mul x y = ok z := h
  rw [hm, Result.match.ok] at he
  exact he.2.1

private theorem uadd_exists {ty} (x y : UScalar ty) (hb : x.val + y.val < 2 ^ ty.numBits) :
    ∃ z, x + y = ok z ∧ z.val = x.val + y.val := by
  have he := UScalar.add_equiv x y
  split at he
  · rename_i z hz
    exact ⟨z, Result.match.isOk.mp hz, he.2.1⟩
  · simp [UScalar.inBounds] at he
    omega
  · exact he.elim

private theorem usub_exists {ty} (x y : UScalar ty) (hb : y.val ≤ x.val) :
    ∃ z, x - y = ok z ∧ z.val = x.val - y.val := by
  have he := UScalar.sub_equiv x y
  split at he
  · rename_i z hz
    exact ⟨z, Result.match.isOk.mp hz, by omega⟩
  · omega
  · exact he.elim

private theorem umul_exists {ty} (x y : UScalar ty) (hb : x.val * y.val ≤ UScalar.max ty) :
    ∃ z, x * y = ok z ∧ z.val = x.val * y.val := by
  have he := UScalar.mul_equiv x y
  split at he
  · rename_i z hz
    exact ⟨z, Result.match.isOk.mp hz, he.2.1⟩
  · omega
  · exact he.elim

private theorem sat_inc_spec (x : Std.U32) :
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

/-! ## Mailbox helper specifications -/

private theorem check_seq_ok {seq : Std.U64}
    (h : mailbox.check_sequence_available seq = ok (core.result.Result.Ok ())) :
    seq.val < types.MAX_U64.val := by
  unfold mailbox.check_sequence_available at h
  by_cases hs : seq = types.MAX_U64
  · simp [hs] at h
  · have hb := seq.hBounds
    have hne : seq.val ≠ types.MAX_U64.val := fun hv => hs (UScalar.eq_of_val_eq hv)
    rw [max_u64_val] at hne ⊢
    simp [UScalarTy.numBits] at hb
    omega

private theorem check_consistent_ok {st : mailbox.MailboxState}
    (h : mailbox.check_mailbox_consistent st = ok (core.result.Result.Ok ())) :
    st.applied_count.val ≤ st.record_count.val ∧ st.record_count.val ≤ st.max_records.val := by
  unfold mailbox.check_mailbox_consistent at h
  by_cases h1 : st.applied_count > st.record_count
  · simp [h1] at h
  · by_cases h2 : st.record_count > st.max_records
    · simp [h1, h2] at h
    · simp only [gt_iff_lt, UScalar.lt_equiv, not_lt] at h1 h2
      exact ⟨h1, h2⟩

private theorem check_compactable_ok {st : mailbox.MailboxState}
    (h : mailbox.check_compactable st = ok (core.result.Result.Ok ())) :
    st.notification_active = false ∧ 0 < st.applied_count.val := by
  unfold mailbox.check_compactable at h
  cases hn : st.notification_active
  · by_cases h0 : st.applied_count = 0#u32
    · simp [hn, h0] at h
    · refine ⟨rfl, ?_⟩
      have : st.applied_count.val ≠ 0 := fun hv => h0 (UScalar.eq_of_val_eq (by simpa using hv))
      omega
  · simp [hn] at h

private theorem compact_spec {st c : mailbox.MailboxState}
    (h : mailbox.compact_one_applied st = ok (core.result.Result.Ok c)) :
    st.applied_count.val ≤ st.record_count.val ∧ st.record_count.val ≤ st.max_records.val ∧
    st.notification_active = false ∧ 0 < st.applied_count.val ∧
    c.record_count.val + 1 = st.record_count.val ∧
    c.applied_count.val + 1 = st.applied_count.val ∧
    c.sequence = st.sequence ∧ c.max_records = st.max_records ∧
    c.notification_active = st.notification_active := by
  unfold mailbox.compact_one_applied at h
  obtain ⟨r0, hr0, h⟩ := result_bind_eq_ok h
  cases r0 with
  | Err e => simp [try_branch_err, from_residual_err] at h
  | Ok u =>
    cases u
    have hc := check_consistent_ok hr0
    simp only [try_branch_ok, bind_ok] at h
    obtain ⟨r1, hr1, h⟩ := result_bind_eq_ok h
    cases r1 with
    | Err e => simp [try_branch_err, from_residual_err] at h
    | Ok u1 =>
      cases u1
      have hk := check_compactable_ok hr1
      simp only [try_branch_ok, bind_ok] at h
      obtain ⟨i, hi, h⟩ := result_bind_eq_ok h
      obtain ⟨i1, hi1, h⟩ := result_bind_eq_ok h
      simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at h
      subst h
      have hiv := usub_ok_val hi
      have hi1v := usub_ok_val hi1
      rw [u32_one_val] at hiv hi1v
      refine ⟨hc.1, hc.2, hk.1, hk.2, ?_, ?_, rfl, rfl, rfl⟩ <;> simp only <;> omega

private theorem make_room_spec {st : mailbox.MailboxState} {r : mailbox.RoomOutcome}
    (h : mailbox.make_room st = ok (core.result.Result.Ok r)) :
    r.state.sequence = st.sequence ∧ r.state.max_records = st.max_records ∧
    r.state.record_count.val < st.max_records.val ∧
    r.evicted_applied.val ≤ 1 ∧
    r.state.record_count.val + r.evicted_applied.val = st.record_count.val ∧
    r.state.applied_count.val + r.evicted_applied.val = st.applied_count.val := by
  unfold mailbox.make_room at h
  by_cases hlt : st.record_count < st.max_records
  · simp only [hlt, ↓reduceIte, Result.ok.injEq, core.result.Result.Ok.injEq] at h
    subst h
    simp only [UScalar.lt_equiv] at hlt
    refine ⟨rfl, rfl, hlt, ?_, ?_, ?_⟩ <;> simp
  · simp only [hlt, ↓reduceIte] at h
    obtain ⟨r0, hr0, h⟩ := result_bind_eq_ok h
    cases r0 with
    | Err e => simp [try_branch_err, from_residual_err] at h
    | Ok c =>
      simp only [try_branch_ok, bind_ok, Result.ok.injEq, core.result.Result.Ok.injEq] at h
      subst h
      have hc := compact_spec hr0
      simp only [UScalar.lt_equiv, not_lt] at hlt
      refine ⟨hc.2.2.2.2.2.2.1, hc.2.2.2.2.2.2.2.1, ?_, ?_, ?_, ?_⟩ <;> simp <;> omega

private theorem enqueue_spec {st : mailbox.MailboxState} {o : mailbox.EnqueueOutcome}
    (h : mailbox.enqueue_record st = ok (core.result.Result.Ok o)) :
    st.sequence.val < types.MAX_U64.val ∧
    st.applied_count.val ≤ st.record_count.val ∧ st.record_count.val ≤ st.max_records.val ∧
    o.assigned_sequence.val = st.sequence.val + 1 ∧
    o.state.sequence = o.assigned_sequence ∧
    o.state.max_records = st.max_records ∧
    o.state.record_count.val ≤ st.max_records.val ∧
    o.evicted_applied.val ≤ 1 ∧
    o.state.record_count.val + o.evicted_applied.val = st.record_count.val + 1 ∧
    o.state.applied_count.val + o.evicted_applied.val = st.applied_count.val := by
  unfold mailbox.enqueue_record at h
  obtain ⟨r0, hr0, h⟩ := result_bind_eq_ok h
  cases r0 with
  | Err e => simp [try_branch_err, from_residual_err] at h
  | Ok u =>
    cases u
    have hseq := check_seq_ok hr0
    simp only [try_branch_ok, bind_ok] at h
    obtain ⟨r1, hr1, h⟩ := result_bind_eq_ok h
    cases r1 with
    | Err e => simp [try_branch_err, from_residual_err] at h
    | Ok u1 =>
      cases u1
      have hc := check_consistent_ok hr1
      simp only [try_branch_ok, bind_ok] at h
      obtain ⟨r2, hr2, h⟩ := result_bind_eq_ok h
      cases r2 with
      | Err e => simp [try_branch_err, from_residual_err] at h
      | Ok room =>
        have hm := make_room_spec hr2
        simp only [try_branch_ok, bind_ok] at h
        obtain ⟨nx, hnx, h⟩ := result_bind_eq_ok h
        obtain ⟨rc, hrc, h⟩ := result_bind_eq_ok h
        simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at h
        subst h
        have hnxv := uadd_ok_val hnx
        have hrcv := uadd_ok_val hrc
        rw [u64_one_val] at hnxv
        rw [u32_one_val] at hrcv
        rw [hm.1] at hnxv
        refine ⟨hseq, hc.1, hc.2, hnxv, rfl, hm.2.1, ?_, hm.2.2.2.1, ?_, hm.2.2.2.2.2⟩ <;>
          simp only <;> omega

/-! ## 1. `mailbox_seq_strictly_monotonic` (`HS-THM-001`) -/

/-- Every admitted enqueue assigns exactly `sequence + 1` (strictly increasing, never wrapping),
    `u64::MAX` fails closed with `SequenceExhausted`, and compaction never touches the sequence. -/
theorem mailbox_seq_strictly_monotonic (s c : mailbox.MailboxState) (o : mailbox.EnqueueOutcome) :
    (s.sequence = types.MAX_U64 →
      mailbox.enqueue_record s =
        ok (core.result.Result.Err types.CoreError.SequenceExhausted)) ∧
    (mailbox.enqueue_record s = ok (core.result.Result.Ok o) →
      s.sequence.val < types.MAX_U64.val ∧
      o.assigned_sequence.val = s.sequence.val + 1 ∧
      o.state.sequence = o.assigned_sequence ∧
      s.sequence.val < o.state.sequence.val) ∧
    (mailbox.compact_one_applied s = ok (core.result.Result.Ok c) → c.sequence = s.sequence) := by
  refine ⟨?_, ?_, ?_⟩
  · intro hs
    simp [mailbox.enqueue_record, mailbox.check_sequence_available, hs, try_branch_err,
      from_residual_err]
  · intro h
    have he := enqueue_spec h
    refine ⟨he.1, he.2.2.2.1, he.2.2.2.2.1, ?_⟩
    rw [he.2.2.2.2.1, he.2.2.2.1]
    omega
  · intro h
    exact (compact_spec h).2.2.2.2.2.2.1

/-! ## 2. `mailbox_compaction_zero_loss` (`HS-THM-002`) -/

/-- Compaction evicts exactly one `Applied` record and only when no notification is active;
    the number of non-applied (`Queued` / `Unknown`) records is preserved by compaction and grows by
    exactly one on every admitted enqueue; the window never exceeds `max_records`; a full window with
    no evictable `Applied` record fails closed with `QueueCapacityExceeded`. -/
theorem mailbox_compaction_zero_loss (s c : mailbox.MailboxState) (o : mailbox.EnqueueOutcome) :
    (mailbox.compact_one_applied s = ok (core.result.Result.Ok c) →
      s.notification_active = false ∧ 0 < s.applied_count.val ∧
      c.record_count.val + 1 = s.record_count.val ∧
      c.applied_count.val + 1 = s.applied_count.val ∧
      c.record_count.val - c.applied_count.val = s.record_count.val - s.applied_count.val) ∧
    (mailbox.enqueue_record s = ok (core.result.Result.Ok o) →
      o.state.record_count.val ≤ s.max_records.val ∧
      o.evicted_applied.val ≤ 1 ∧
      o.state.applied_count.val ≤ s.applied_count.val ∧
      o.state.record_count.val - o.state.applied_count.val =
        s.record_count.val - s.applied_count.val + 1) ∧
    (s.sequence ≠ types.MAX_U64 →
      s.applied_count.val ≤ s.record_count.val →
      s.record_count = s.max_records →
      (s.applied_count.val = 0 ∨ s.notification_active = true) →
      mailbox.enqueue_record s =
        ok (core.result.Result.Err types.CoreError.QueueCapacityExceeded)) := by
  refine ⟨?_, ?_, ?_⟩
  · intro h
    have hc := compact_spec h
    refine ⟨hc.2.2.1, hc.2.2.2.1, hc.2.2.2.2.1, hc.2.2.2.2.2.1, ?_⟩
    omega
  · intro h
    have he := enqueue_spec h
    refine ⟨he.2.2.2.2.2.2.1, he.2.2.2.2.2.2.2.1, ?_, ?_⟩ <;> omega
  · intro hseq hac hfull hno
    have hnlt1 : ¬ (s.applied_count > s.record_count) := by
      simp only [gt_iff_lt, UScalar.lt_equiv, not_lt]; exact hac
    have hnlt2 : ¬ (s.record_count > s.max_records) := by
      rw [hfull]; simp
    have hnlt3 : ¬ (s.record_count < s.max_records) := by
      rw [hfull]; simp
    have hcons : mailbox.check_mailbox_consistent s = ok (core.result.Result.Ok ()) := by
      simp [mailbox.check_mailbox_consistent, hnlt1, hnlt2]
    have hcomp : mailbox.check_compactable s =
        ok (core.result.Result.Err types.CoreError.QueueCapacityExceeded) := by
      unfold mailbox.check_compactable
      rcases hno with h0 | hn
      · have hz : s.applied_count = 0#u32 := UScalar.eq_of_val_eq (by simpa using h0)
        cases hna : s.notification_active <;> simp [hz]
      · simp [hn]
    simp [mailbox.enqueue_record, mailbox.check_sequence_available, hseq, hcons, mailbox.make_room,
      hnlt3, mailbox.compact_one_applied, hcomp, try_branch_ok, try_branch_err, from_residual_err]

/-! ## 11. `mailbox_batch_compaction_zero_loss` (`HS-THM-011`) -/

/-- Batch compaction evicts exactly `drop` applied records while preserving `sequence`,
    the non-applied (`Queued` / `Unknown`) count, and mailbox well-formedness; it is total and
    succeeds across the entire consistent admissible domain (with exact zero-drop identity),
    fails closed with `InvalidCompaction` on inconsistent mailboxes, and fails closed with
    `QueueCapacityExceeded` for any positive `drop` whenever a notification is active or fewer
    than `drop` applied records exist. -/
theorem mailbox_batch_compaction_zero_loss (s c : mailbox.MailboxState) (drop : Std.U32) :
    (mailbox.compact_applied_batch s drop = ok (core.result.Result.Ok c) →
      s.applied_count.val ≤ s.record_count.val ∧ s.record_count.val ≤ s.max_records.val ∧
      (drop.val = 0 ∨ (s.notification_active = false ∧ drop.val ≤ s.applied_count.val)) ∧
      c.sequence = s.sequence ∧ c.max_records = s.max_records ∧
      c.notification_active = s.notification_active ∧
      c.record_count.val + drop.val = s.record_count.val ∧
      c.applied_count.val + drop.val = s.applied_count.val ∧
      c.record_count.val - c.applied_count.val = s.record_count.val - s.applied_count.val ∧
      c.applied_count.val ≤ c.record_count.val ∧ c.record_count.val ≤ c.max_records.val) ∧
    (s.applied_count.val ≤ s.record_count.val →
      s.record_count.val ≤ s.max_records.val →
      0 < drop.val →
      (s.notification_active = true ∨ s.applied_count.val < drop.val) →
      mailbox.compact_applied_batch s drop =
        ok (core.result.Result.Err types.CoreError.QueueCapacityExceeded)) ∧
    ((s.record_count.val < s.applied_count.val ∨ s.max_records.val < s.record_count.val) →
      mailbox.compact_applied_batch s drop =
        ok (core.result.Result.Err types.CoreError.InvalidCompaction)) ∧
    (s.applied_count.val ≤ s.record_count.val →
      s.record_count.val ≤ s.max_records.val →
      mailbox.compact_applied_batch s 0#u32 = ok (core.result.Result.Ok s)) ∧
    (s.applied_count.val ≤ s.record_count.val →
      s.record_count.val ≤ s.max_records.val →
      (drop.val = 0 ∨ (s.notification_active = false ∧ drop.val ≤ s.applied_count.val)) →
      ∃ c', mailbox.compact_applied_batch s drop = ok (core.result.Result.Ok c') ∧
        c'.sequence = s.sequence ∧ c'.max_records = s.max_records ∧
        c'.notification_active = s.notification_active ∧
        c'.record_count.val + drop.val = s.record_count.val ∧
        c'.applied_count.val + drop.val = s.applied_count.val) := by
  have hmk_cons : s.applied_count.val ≤ s.record_count.val →
      s.record_count.val ≤ s.max_records.val →
      mailbox.check_mailbox_consistent s = ok (core.result.Result.Ok ()) := by
    intro hac hrm
    have hnlt1 : ¬ (s.applied_count > s.record_count) := by
      simp only [gt_iff_lt, UScalar.lt_equiv, not_lt]; exact hac
    have hnlt2 : ¬ (s.record_count > s.max_records) := by
      simp only [gt_iff_lt, UScalar.lt_equiv, not_lt]; exact hrm
    simp [mailbox.check_mailbox_consistent, hnlt1, hnlt2]
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro h
    unfold mailbox.compact_applied_batch at h
    obtain ⟨r0, hr0, h⟩ := result_bind_eq_ok h
    cases r0 with
    | Err e => simp [try_branch_err, from_residual_err] at h
    | Ok u =>
      cases u
      have hc := check_consistent_ok hr0
      simp only [try_branch_ok, bind_ok] at h
      by_cases hd0 : drop = 0#u32
      · simp only [hd0, ↓reduceIte, Result.ok.injEq, core.result.Result.Ok.injEq] at h
        subst h
        have hdv : drop.val = 0 := by rw [hd0]; rfl
        refine ⟨hc.1, hc.2, Or.inl hdv, rfl, rfl, rfl, ?_, ?_, rfl, hc.1, hc.2⟩ <;> omega
      · simp only [hd0, ↓reduceIte] at h
        cases hna : s.notification_active
        · simp only [hna, Bool.false_eq_true, ↓reduceIte] at h
          by_cases hgt : drop > s.applied_count
          · simp [hgt] at h
          · simp only [hgt, ↓reduceIte] at h
            obtain ⟨i, hi, h⟩ := result_bind_eq_ok h
            obtain ⟨i1, hi1, h⟩ := result_bind_eq_ok h
            simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at h
            subst h
            have hiv := usub_ok_val hi
            have hi1v := usub_ok_val hi1
            simp only [gt_iff_lt, UScalar.lt_equiv, not_lt] at hgt
            refine ⟨hc.1, hc.2, Or.inr ⟨rfl, hgt⟩, rfl, rfl, rfl, ?_, ?_, ?_, ?_, ?_⟩ <;>
              simp only <;> omega
        · simp [hna] at h
  · intro hac hrm hpos hno
    have hcons := hmk_cons hac hrm
    have hne0 : drop ≠ 0#u32 := by
      intro hz
      have : drop.val = 0 := by rw [hz]; rfl
      omega
    unfold mailbox.compact_applied_batch
    simp only [hcons, try_branch_ok, bind_ok, hne0, ↓reduceIte]
    rcases hno with hna | hlt
    · simp [hna]
    · have hgt : drop > s.applied_count := by
        simp only [gt_iff_lt, UScalar.lt_equiv]; exact hlt
      cases hna : s.notification_active <;> simp [hgt]
  · intro hbad
    rcases hbad with h1 | h2
    · have hgt : s.applied_count > s.record_count := by
        simp only [gt_iff_lt, UScalar.lt_equiv]; exact h1
      simp [mailbox.compact_applied_batch, mailbox.check_mailbox_consistent, hgt,
        try_branch_err, from_residual_err]
    · by_cases hgt : s.applied_count > s.record_count
      · simp [mailbox.compact_applied_batch, mailbox.check_mailbox_consistent, hgt,
          try_branch_err, from_residual_err]
      · have hgt2 : s.record_count > s.max_records := by
          simp only [gt_iff_lt, UScalar.lt_equiv]; exact h2
        simp [mailbox.compact_applied_batch, mailbox.check_mailbox_consistent, hgt, hgt2,
          try_branch_err, from_residual_err]
  · intro hac hrm
    have hcons := hmk_cons hac hrm
    simp [mailbox.compact_applied_batch, hcons, try_branch_ok]
  · intro hac hrm hallow
    have hcons := hmk_cons hac hrm
    by_cases hd0 : drop = 0#u32
    · subst hd0
      refine ⟨s, by simp [mailbox.compact_applied_batch, hcons, try_branch_ok],
        rfl, rfl, rfl, ?_, ?_⟩ <;> simp
    · rcases hallow with hz | ⟨hna, hle⟩
      · have : drop = 0#u32 := UScalar.eq_of_val_eq (by simpa using hz)
        exact absurd this hd0
      · have hng : ¬ (drop > s.applied_count) := by
          simp only [gt_iff_lt, UScalar.lt_equiv, not_lt]; exact hle
        obtain ⟨i, hi, hiv⟩ := usub_exists s.record_count drop (by omega)
        obtain ⟨i1, hi1, hi1v⟩ := usub_exists s.applied_count drop hle
        refine ⟨{ s with record_count := i, applied_count := i1 }, ?_, rfl, rfl, rfl, ?_, ?_⟩
        · simp [mailbox.compact_applied_batch, hcons, try_branch_ok, hd0, hna, hng, hi, hi1]
        · show i.val + drop.val = s.record_count.val; omega
        · show i1.val + drop.val = s.applied_count.val; omega

/-! ## 10. `freeze_unfreeze_fence_roundtrip` (`HS-THM-010`) -/

/-- `freeze` refuses an already-frozen session and `unfreeze` a non-frozen one; an admitted
    freeze saves the fence and preserves both stop latches, and its unfreeze restores the fence;
    the round trip is not vacuous: from every unfrozen state both steps succeed and return the
    original fence with the latches, input state and access mode intact. -/
theorem freeze_unfreeze_fence_roundtrip (s s1 : fence.SessionGuardState) :
    (s.frozen = true →
      fence.freeze_session s = ok (core.result.Result.Err types.CoreError.AlreadyFrozen)) ∧
    (s.frozen = false →
      fence.unfreeze_session s = ok (core.result.Result.Err types.CoreError.NotFrozen)) ∧
    (fence.freeze_session s = ok (core.result.Result.Ok s1) →
      s.frozen = false ∧ s1.frozen = true ∧ s1.pre_freeze_fence = s.fence ∧
      s1.security_stopped = s.security_stopped ∧ s1.stop_requested = s.stop_requested ∧
      ∃ s2, fence.unfreeze_session s1 = ok (core.result.Result.Ok s2) ∧
        s2.fence = s.fence ∧ s2.frozen = false ∧
        s2.security_stopped = s.security_stopped ∧ s2.stop_requested = s.stop_requested ∧
        s2.input_state = s.input_state ∧ s2.access_mode = s.access_mode) ∧
    (s.frozen = false →
      ∃ s1 s2, fence.freeze_session s = ok (core.result.Result.Ok s1) ∧
        fence.unfreeze_session s1 = ok (core.result.Result.Ok s2) ∧
        s1.frozen = true ∧ s1.pre_freeze_fence = s.fence ∧
        s2.fence = s.fence ∧ s2.frozen = false ∧
        s2.security_stopped = s.security_stopped ∧ s2.stop_requested = s.stop_requested ∧
        s2.input_state = s.input_state ∧ s2.access_mode = s.access_mode) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro hf
    simp [fence.freeze_session, hf]
  · intro hf
    simp [fence.unfreeze_session, hf]
  · intro h
    unfold fence.freeze_session at h
    cases hf : s.frozen with
    | true => simp [hf] at h
    | false =>
      simp only [hf] at h
      simp at h
      subst h
      exact ⟨rfl, rfl, rfl, rfl, rfl, _, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  · intro hf
    rcases s with ⟨f, pf, i, a, fr, st, se⟩
    simp only at hf
    subst hf
    refine ⟨⟨f, f, i, a, true, st, se⟩, ⟨f, f, i, a, false, st, se⟩, ?_, ?_, rfl, rfl, rfl, rfl,
      rfl, rfl, rfl, rfl⟩
    · simp [fence.freeze_session]
    · simp [fence.unfreeze_session]

/-! ## 3. `fence_delivery_safety` (`HS-THM-003`) -/

/-- Delivery is admitted iff the fence is open, the session is neither frozen, stopped nor
    security-stopped, and the input is idle; every refusal carries the exact code in the precedence
    `security_stopped > session_stopped > session_frozen > reconciliation_required > fence_held >
    input_ineligible`. -/
theorem fence_delivery_safety (s : fence.SessionGuardState) :
    (fence.admit_delivery s = ok (core.result.Result.Ok ()) ↔
      s.fence = types.Fence.Open ∧ s.frozen = false ∧ s.stop_requested = false ∧
      s.security_stopped = false ∧ s.input_state = types.InputState.Idle) ∧
    (s.security_stopped = true ∨ s.input_state = types.InputState.SecurityStop →
      fence.admit_delivery s = ok (core.result.Result.Err types.CoreError.SecurityStopped)) ∧
    (s.security_stopped = false → s.input_state ≠ types.InputState.SecurityStop →
      s.stop_requested = true →
      fence.admit_delivery s = ok (core.result.Result.Err types.CoreError.SessionStopped)) ∧
    (s.security_stopped = false → s.input_state ≠ types.InputState.SecurityStop →
      s.stop_requested = false → s.frozen = true →
      fence.admit_delivery s = ok (core.result.Result.Err types.CoreError.SessionFrozen)) ∧
    (s.security_stopped = false → s.input_state ≠ types.InputState.SecurityStop →
      s.stop_requested = false → s.frozen = false → s.fence = types.Fence.Unknown →
      fence.admit_delivery s =
        ok (core.result.Result.Err types.CoreError.ReconciliationRequired)) ∧
    (s.security_stopped = false → s.input_state ≠ types.InputState.SecurityStop →
      s.stop_requested = false → s.frozen = false → s.fence = types.Fence.Held →
      fence.admit_delivery s = ok (core.result.Result.Err types.CoreError.FenceHeld)) ∧
    (s.security_stopped = false → s.input_state ≠ types.InputState.SecurityStop →
      s.stop_requested = false → s.frozen = false →
      s.fence = types.Fence.Open → s.input_state ≠ types.InputState.Idle →
      fence.admit_delivery s = ok (core.result.Result.Err types.CoreError.InputIneligible)) := by
  rcases s with ⟨f, pf, i, a, fr, st, se⟩
  cases f <;> cases i <;> cases fr <;> cases st <;> cases se <;>
    simp [fence.admit_delivery, fence.check_not_security_stopped, fence.is_security_latched,
      fence.check_not_stop_requested, fence.check_not_frozen, fence.check_fence_open,
      fence.check_input_idle, try_branch_ok, try_branch_err, from_residual_err]

/-! ## 4. `security_stop_and_locked_irreversible` (`HS-THM-004`) -/

/-- Frame lemma: every admitted guard command either keeps the security latch fields and the
    access mode or (for the latching / access commands) moves them only in the allowed direction. -/
private theorem guard_latches_preserved (s s' : fence.SessionGuardState) (cmd : fence.GuardCommand)
    (h : fence.apply_guard_command s cmd = ok (core.result.Result.Ok s')) :
    (s.security_stopped = true → s'.security_stopped = true) ∧
    (s.input_state = types.InputState.SecurityStop →
      s'.input_state = types.InputState.SecurityStop) ∧
    (s.access_mode = types.AccessMode.Locked → s'.access_mode = types.AccessMode.Locked) := by
  rcases s with ⟨f, pf, i, a, fr, st, se⟩
  cases cmd with
  | HoldFence =>
    cases fr <;> cases f <;> cases pf <;>
      simp [fence.apply_guard_command, fence.hold_fence, fence.check_fence_known,
        fence.check_saved_fence_known, fence.with_fence, try_branch_ok, try_branch_err,
        from_residual_err] at h <;> subst h <;> simp
  | MarkFenceUnknown =>
    cases fr <;> simp [fence.apply_guard_command, fence.mark_fence_unknown,
      fence.with_fence] at h <;> subst h <;> simp
  | TriggerSecurityStop =>
    simp [fence.apply_guard_command, fence.trigger_security_stop] at h; subst h; simp
  | RequestStop =>
    simp [fence.apply_guard_command, fence.request_stop] at h; subst h; simp
  | ReleaseFence =>
    cases se <;> cases i <;> cases fr <;> cases f <;>
      simp [fence.apply_guard_command, fence.release_fence, fence.check_not_security_stopped,
        fence.is_security_latched, fence.check_not_frozen, fence.with_fence, try_branch_ok,
        try_branch_err, from_residual_err] at h <;> subst h <;> simp
  | SetInputState nx =>
    cases se <;> cases i <;> cases nx <;>
      simp [fence.apply_guard_command, fence.set_input_state, fence.check_not_security_stopped,
        fence.is_security_latched, fence.check_not_unknown_to_idle, fence.with_input_state,
        fence.trigger_security_stop, try_branch_ok, try_branch_err, from_residual_err] at h <;>
      subst h <;> simp
  | ReconcileInputState hl n =>
    by_cases hn : n = 0#u32
    · subst hn
      cases se <;> cases i <;> cases st <;> cases hl <;>
        simp [fence.apply_guard_command, fence.reconcile_input_state,
          fence.check_reconcile_allowed, fence.check_not_security_stopped,
          fence.is_security_latched, fence.check_not_stop_requested, fence.check_runner_healthy,
          try_branch_ok, try_branch_err, from_residual_err] at h <;> subst h <;> simp
    · cases se <;> cases i <;> cases st <;> cases hl <;>
        simp [fence.apply_guard_command, fence.reconcile_input_state,
          fence.check_reconcile_allowed, fence.check_not_security_stopped,
          fence.is_security_latched, fence.check_not_stop_requested, fence.check_runner_healthy,
          hn, try_branch_ok, try_branch_err, from_residual_err] at h
  | ReconcileFence hl n =>
    by_cases hn : n = 0#u32
    · subst hn
      cases se <;> cases i <;> cases st <;> cases hl <;> cases fr <;> cases f <;>
        simp [fence.apply_guard_command, fence.reconcile_fence,
          fence.check_reconcile_allowed, fence.check_not_security_stopped,
          fence.is_security_latched, fence.check_not_stop_requested, fence.check_runner_healthy,
          fence.check_not_frozen, fence.with_fence, try_branch_ok, try_branch_err,
          from_residual_err] at h <;> subst h <;> simp
    · cases se <;> cases i <;> cases st <;> cases hl <;>
        simp [fence.apply_guard_command, fence.reconcile_fence,
          fence.check_reconcile_allowed, fence.check_not_security_stopped,
          fence.is_security_latched, fence.check_not_stop_requested, fence.check_runner_healthy,
          hn, try_branch_ok, try_branch_err, from_residual_err] at h
  | SetAccessMode rq gm =>
    cases a <;> cases rq <;> cases gm <;>
      simp [fence.apply_guard_command, fence.set_access_mode, fence.check_locked_immutable,
        fence.check_access_ceiling, types.access_rank, try_branch_ok, try_branch_err,
        from_residual_err] at h <;> subst h <;> simp
  | Freeze =>
    cases fr <;> simp [fence.apply_guard_command, fence.freeze_session] at h; subst h; simp
  | Unfreeze =>
    cases fr <;> simp [fence.apply_guard_command, fence.unfreeze_session] at h; subst h; simp

/-- `security_stopped`, `input_state = SecurityStop` and `access_mode = Locked` are irreversible
    across arbitrary traces of guard commands; `trigger_security_stop` latches both security
    fields; a `Locked` session refuses every attempt to leave `Locked`, and no access mode may
    exceed the global ceiling. -/
theorem security_stop_and_locked_irreversible (s s' t : fence.SessionGuardState)
    (cmd : fence.GuardCommand) (rq gm : types.AccessMode) :
    (fence.apply_guard_command s cmd = ok (core.result.Result.Ok s') →
      (s.security_stopped = true → s'.security_stopped = true) ∧
      (s.input_state = types.InputState.SecurityStop →
        s'.input_state = types.InputState.SecurityStop) ∧
      (s.access_mode = types.AccessMode.Locked → s'.access_mode = types.AccessMode.Locked)) ∧
    (fence.trigger_security_stop s = ok t →
      t.security_stopped = true ∧ t.input_state = types.InputState.SecurityStop) ∧
    (s.access_mode = types.AccessMode.Locked → rq ≠ types.AccessMode.Locked →
      fence.set_access_mode s rq gm =
        ok (core.result.Result.Err types.CoreError.LockedAccessImmutable)) ∧
    (fence.set_access_mode s rq gm = ok (core.result.Result.Ok s') →
      ∃ r g, types.access_rank rq = ok r ∧ types.access_rank gm = ok g ∧ r.val ≤ g.val) := by
  refine ⟨guard_latches_preserved s s' cmd, ?_, ?_, ?_⟩
  · intro h
    simp [fence.trigger_security_stop] at h
    subst h
    simp
  · intro hl hrq
    rcases s with ⟨f, pf, i, a, fr, st, se⟩
    simp only at hl
    subst hl
    cases rq <;> simp_all [fence.set_access_mode, fence.check_locked_immutable, try_branch_err,
      from_residual_err]
  · intro h
    rcases s with ⟨f, pf, i, a, fr, st, se⟩
    cases a <;> cases rq <;> cases gm <;>
      simp [fence.set_access_mode, fence.check_locked_immutable, fence.check_access_ceiling,
        types.access_rank, try_branch_ok, try_branch_err, from_residual_err] at h ⊢

/-! ## 5. `input_state_reconcile_soundness` (`HS-THM-005`) -/

/-- Under the reachable frozen-fence invariant (`frozen -> fence = pre_freeze_fence`), an admitted
    guard command moves an `Unknown` fence out of `Unknown` only as
    `ReconcileFence true 0` (healthy runner, zero unknown in-flight records): in particular the
    `Unknown -> Held -> Open` route through `hold_fence` / `release_fence` is closed. -/
private theorem unknown_fence_exit_only_via_reconcile (s s' : fence.SessionGuardState)
    (cmd : fence.GuardCommand) (hinv : s.frozen = true → s.fence = s.pre_freeze_fence)
    (hu : s.fence = types.Fence.Unknown)
    (h : fence.apply_guard_command s cmd = ok (core.result.Result.Ok s'))
    (hne : s'.fence ≠ types.Fence.Unknown) :
    cmd = fence.GuardCommand.ReconcileFence true 0#u32 := by
  rcases s with ⟨f, pf, i, a, fr, st, se⟩
  simp only at hinv hu
  subst hu
  cases cmd with
  | HoldFence =>
    simp [fence.apply_guard_command, fence.hold_fence, fence.check_fence_known, try_branch_err,
      from_residual_err] at h
  | MarkFenceUnknown =>
    cases fr <;> simp [fence.apply_guard_command, fence.mark_fence_unknown,
      fence.with_fence] at h <;> subst h <;> simp at hne
  | TriggerSecurityStop =>
    simp [fence.apply_guard_command, fence.trigger_security_stop] at h; subst h; simp at hne
  | RequestStop =>
    simp [fence.apply_guard_command, fence.request_stop] at h; subst h; simp at hne
  | ReleaseFence =>
    cases se <;> cases i <;> cases fr <;>
      simp [fence.apply_guard_command, fence.release_fence, fence.check_not_security_stopped,
        fence.is_security_latched, fence.check_not_frozen, try_branch_ok, try_branch_err,
        from_residual_err] at h
  | SetInputState nx =>
    cases se <;> cases i <;> cases nx <;>
      simp [fence.apply_guard_command, fence.set_input_state, fence.check_not_security_stopped,
        fence.is_security_latched, fence.check_not_unknown_to_idle, fence.with_input_state,
        fence.trigger_security_stop, try_branch_ok, try_branch_err, from_residual_err] at h <;>
      subst h <;> simp at hne
  | ReconcileInputState hl n =>
    by_cases hn : n = 0#u32
    · subst hn
      cases se <;> cases i <;> cases st <;> cases hl <;>
        simp [fence.apply_guard_command, fence.reconcile_input_state,
          fence.check_reconcile_allowed, fence.check_not_security_stopped,
          fence.is_security_latched, fence.check_not_stop_requested, fence.check_runner_healthy,
          try_branch_ok, try_branch_err, from_residual_err] at h <;> subst h <;> simp at hne
    · cases se <;> cases i <;> cases st <;> cases hl <;>
        simp [fence.apply_guard_command, fence.reconcile_input_state,
          fence.check_reconcile_allowed, fence.check_not_security_stopped,
          fence.is_security_latched, fence.check_not_stop_requested, fence.check_runner_healthy,
          hn, try_branch_ok, try_branch_err, from_residual_err] at h
  | ReconcileFence hl n =>
    cases hl
    · cases se <;> cases i <;> cases st <;>
        simp [fence.apply_guard_command, fence.reconcile_fence,
          fence.check_reconcile_allowed, fence.check_not_security_stopped,
          fence.is_security_latched, fence.check_not_stop_requested, fence.check_runner_healthy,
          try_branch_ok, try_branch_err, from_residual_err] at h
    · by_cases hn : n = 0#u32
      · subst hn
        rfl
      · cases se <;> cases i <;> cases st <;>
          simp [fence.apply_guard_command, fence.reconcile_fence,
            fence.check_reconcile_allowed, fence.check_not_security_stopped,
            fence.is_security_latched, fence.check_not_stop_requested,
            fence.check_runner_healthy, hn, try_branch_ok, try_branch_err,
            from_residual_err] at h
  | SetAccessMode rq gm =>
    cases a <;> cases rq <;> cases gm <;>
      simp [fence.apply_guard_command, fence.set_access_mode, fence.check_locked_immutable,
        fence.check_access_ceiling, types.access_rank, try_branch_ok, try_branch_err,
        from_residual_err] at h <;> subst h <;> simp at hne
  | Freeze =>
    cases fr <;> simp [fence.apply_guard_command, fence.freeze_session] at h
    subst h
    simp at hne
  | Unfreeze =>
    cases fr
    · simp [fence.apply_guard_command, fence.unfreeze_session] at h
    · have hp := hinv rfl
      subst hp
      simp [fence.apply_guard_command, fence.unfreeze_session] at h
      subst h
      simp at hne

/-- `Unknown -> Idle` (input) and `Unknown -> Open` (fence) recovery happens only under a
    verified healthy-runner signal with zero unknown in-flight records, never while stopped or
    security-stopped; a security stop fails reconciliation closed; under a healthy signal an
    `Unknown` input does recover (no stall trap); `set_input_state` can never perform
    `Unknown -> Idle`; `hold_fence` refuses an `Unknown` fence (also a saved one while frozen)
    with `ReconciliationRequired`, and under the reachable frozen-fence invariant no admitted
    guard command other than `ReconcileFence true 0` moves the fence out of `Unknown`. -/
theorem input_state_reconcile_soundness (s s' : fence.SessionGuardState) (hl : Bool)
    (n : Std.U32) :
    (fence.reconcile_input_state s hl n = ok (core.result.Result.Ok s') →
      s.security_stopped = false ∧ s.stop_requested = false ∧ hl = true ∧ n.val = 0 ∧
      s'.security_stopped = s.security_stopped ∧ s'.fence = s.fence ∧
      (s.input_state = types.InputState.Unknown → s'.input_state = types.InputState.Idle)) ∧
    (fence.reconcile_fence s hl n = ok (core.result.Result.Ok s') →
      s.security_stopped = false ∧ s.stop_requested = false ∧ hl = true ∧ n.val = 0 ∧
      s.frozen = false ∧ s'.security_stopped = s.security_stopped ∧
      s'.input_state = s.input_state ∧
      (s.fence = types.Fence.Unknown → s'.fence = types.Fence.Open)) ∧
    (s.security_stopped = true →
      fence.reconcile_input_state s hl n =
        ok (core.result.Result.Err types.CoreError.SecurityStopped) ∧
      fence.reconcile_fence s hl n =
        ok (core.result.Result.Err types.CoreError.SecurityStopped)) ∧
    (s.input_state = types.InputState.Unknown → s.security_stopped = false →
      s.stop_requested = false →
      fence.reconcile_input_state s true 0#u32 =
        ok (core.result.Result.Ok { s with input_state := types.InputState.Idle })) ∧
    (s.input_state = types.InputState.Unknown →
      ∀ t, fence.set_input_state s types.InputState.Idle ≠ ok (core.result.Result.Ok t)) ∧
    (s.fence = types.Fence.Unknown →
      fence.hold_fence s = ok (core.result.Result.Err types.CoreError.ReconciliationRequired)) ∧
    (s.frozen = true → s.pre_freeze_fence = types.Fence.Unknown →
      fence.hold_fence s = ok (core.result.Result.Err types.CoreError.ReconciliationRequired)) ∧
    (∀ cmd t, (s.frozen = true → s.fence = s.pre_freeze_fence) → s.fence = types.Fence.Unknown →
      fence.apply_guard_command s cmd = ok (core.result.Result.Ok t) →
      t.fence ≠ types.Fence.Unknown → cmd = fence.GuardCommand.ReconcileFence true 0#u32) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, fun cmd t hinv hu h hne =>
    unknown_fence_exit_only_via_reconcile s t cmd hinv hu h hne⟩ <;>
  rcases s with ⟨f, pf, i, a, fr, st, se⟩
  · intro h
    by_cases hn : n = 0#u32
    · subst hn
      cases se <;> cases i <;> cases st <;> cases hl <;>
        simp [fence.reconcile_input_state, fence.check_reconcile_allowed,
          fence.check_not_security_stopped, fence.is_security_latched,
          fence.check_not_stop_requested, fence.check_runner_healthy, try_branch_ok,
          try_branch_err, from_residual_err] at h ⊢ <;> subst h <;> simp
    · cases se <;> cases i <;> cases st <;> cases hl <;>
        simp [fence.reconcile_input_state, fence.check_reconcile_allowed,
          fence.check_not_security_stopped, fence.is_security_latched,
          fence.check_not_stop_requested, fence.check_runner_healthy, hn, try_branch_ok,
          try_branch_err, from_residual_err] at h
  · intro h
    by_cases hn : n = 0#u32
    · subst hn
      cases se <;> cases i <;> cases st <;> cases hl <;> cases fr <;> cases f <;>
        simp [fence.reconcile_fence, fence.check_reconcile_allowed,
          fence.check_not_security_stopped, fence.is_security_latched,
          fence.check_not_stop_requested, fence.check_runner_healthy, fence.check_not_frozen,
          fence.with_fence, try_branch_ok, try_branch_err, from_residual_err] at h ⊢ <;>
        subst h <;> simp
    · cases se <;> cases i <;> cases st <;> cases hl <;> cases fr <;>
        simp [fence.reconcile_fence, fence.check_reconcile_allowed,
          fence.check_not_security_stopped, fence.is_security_latched,
          fence.check_not_stop_requested, fence.check_runner_healthy, fence.check_not_frozen,
          hn, try_branch_ok, try_branch_err, from_residual_err] at h
  · intro hse
    simp only at hse
    subst hse
    simp [fence.reconcile_input_state, fence.reconcile_fence, fence.check_reconcile_allowed,
      fence.check_not_security_stopped, fence.is_security_latched, try_branch_err,
      from_residual_err]
  · intro hi hse hst
    simp only at hi hse hst
    subst hi hse hst
    simp [fence.reconcile_input_state, fence.check_reconcile_allowed,
      fence.check_not_security_stopped, fence.is_security_latched,
      fence.check_not_stop_requested, fence.check_runner_healthy, try_branch_ok]
  · intro hi t
    simp only at hi
    subst hi
    cases se <;>
      simp [fence.set_input_state, fence.check_not_security_stopped, fence.is_security_latched,
        fence.check_not_unknown_to_idle, try_branch_ok, try_branch_err, from_residual_err]
  · intro hu
    simp only at hu
    subst hu
    simp [fence.hold_fence, fence.check_fence_known, try_branch_err, from_residual_err]
  · intro hfr hp
    simp only at hfr hp
    subst hfr hp
    cases f <;>
      simp [fence.hold_fence, fence.check_fence_known, fence.check_saved_fence_known,
        try_branch_ok, try_branch_err, from_residual_err]

/-! ## 6. `goal_chain_progress_and_termination` (`HS-THM-006`) -/

private theorem check_active_ok {gs : types.GoalState}
    (h : goal.check_goal_active gs = ok (core.result.Result.Ok ())) :
    gs = types.GoalState.Active := by
  cases gs <;> simp [goal.check_goal_active] at h ⊢

private theorem check_predicate_ok {b : Bool}
    (h : goal.check_predicate b = ok (core.result.Result.Ok ())) : b = true := by
  cases b <;> simp [goal.check_predicate] at h ⊢

private theorem check_index_ok {g : goal.GoalChainState}
    (h : goal.check_index_in_range g = ok (core.result.Result.Ok ())) :
    g.current_index.val < g.step_count.val := by
  unfold goal.check_index_in_range at h
  by_cases hl : g.current_index < g.step_count
  · simpa using hl
  · simp [hl] at h

private theorem check_nudges_ok {g : goal.GoalChainState}
    (h : goal.check_nudges_in_range g = ok (core.result.Result.Ok ())) :
    g.nudges_sent.val < g.max_nudges.val := by
  unfold goal.check_nudges_in_range at h
  by_cases hl : g.nudges_sent < g.max_nudges
  · simpa using hl
  · simp [hl] at h

private theorem check_quiescent_ok {p : goal.QuiescenceProbe} {gr : Std.U64}
    (h : goal.check_quiescent p gr = ok (core.result.Result.Ok ())) :
    goal.is_truly_quiescent p gr = ok true := by
  unfold goal.check_quiescent at h
  obtain ⟨b, hb, h⟩ := result_bind_eq_ok h
  cases b
  · simp at h
  · exact hb

private theorem check_positive_u32_ok {x : Std.U32}
    (h : goal.check_positive_u32 x = ok (core.result.Result.Ok ())) : 1 ≤ x.val := by
  unfold goal.check_positive_u32 at h
  by_cases hx : x = 0#u32
  · simp [hx] at h
  · have : x.val ≠ 0 := fun hv => hx (UScalar.eq_of_val_eq (by simpa using hv))
    omega

private theorem check_positive_grace_ok {x : Std.U64}
    (h : goal.check_positive_grace x = ok (core.result.Result.Ok ())) : 1 ≤ x.val := by
  unfold goal.check_positive_grace at h
  by_cases hx : x = 0#u64
  · simp [hx] at h
  · have : x.val ≠ 0 := fun hv => hx (UScalar.eq_of_val_eq (by simpa using hv))
    omega

/-- Postcondition of an admitted `goal_advance`. -/
private theorem goal_advance_ok_spec (g : goal.GoalChainState) (o : goal.GoalStepOutcome) (b : Bool)
    (h : goal.goal_advance g b = ok (core.result.Result.Ok o)) :
      g.state = types.GoalState.Active ∧ b = true ∧
      g.current_index.val < g.step_count.val ∧
      o.state.step_count = g.step_count ∧ o.state.nudges_sent.val = 0 ∧
      ((g.current_index.val + 1 < g.step_count.val ∧ o.state.state = types.GoalState.Active ∧
          o.state.current_index.val = g.current_index.val + 1 ∧
          o.action = types.GoalAction.AdvanceStep) ∨
        (g.current_index.val + 1 = g.step_count.val ∧
          o.state.state = types.GoalState.Satisfied ∧
          o.action = types.GoalAction.CompleteGoal)) := by
  unfold goal.goal_advance at h
  obtain ⟨r0, hr0, h⟩ := result_bind_eq_ok h
  cases r0 with
  | Err e => simp [try_branch_err, from_residual_err] at h
  | Ok u =>
    cases u
    simp only [try_branch_ok, bind_ok] at h
    obtain ⟨r1, hr1, h⟩ := result_bind_eq_ok h
    cases r1 with
    | Err e => simp [try_branch_err, from_residual_err] at h
    | Ok u1 =>
      cases u1
      simp only [try_branch_ok, bind_ok] at h
      obtain ⟨r2, hr2, h⟩ := result_bind_eq_ok h
      cases r2 with
      | Err e => simp [try_branch_err, from_residual_err] at h
      | Ok u2 =>
        cases u2
        simp only [try_branch_ok, bind_ok] at h
        have hact := check_active_ok hr0
        have hpred := check_predicate_ok hr1
        have hidx := check_index_ok hr2
        obtain ⟨nx, hnx, h⟩ := result_bind_eq_ok h
        have hnxv := uadd_ok_val hnx
        rw [u32_one_val] at hnxv
        by_cases hlt : nx < g.step_count
        · simp only [hlt, ↓reduceIte, Result.ok.injEq, core.result.Result.Ok.injEq] at h
          subst h
          simp only [UScalar.lt_equiv] at hlt
          refine ⟨hact, hpred, hidx, rfl, by simp, Or.inl ⟨by omega, rfl, hnxv, rfl⟩⟩
        · simp only [hlt, ↓reduceIte, Result.ok.injEq, core.result.Result.Ok.injEq] at h
          subst h
          simp only [UScalar.lt_equiv, not_lt] at hlt
          refine ⟨hact, hpred, hidx, rfl, by simp, Or.inr ⟨by omega, rfl, rfl⟩⟩

/-- Postcondition of an admitted `goal_nudge`. -/
private theorem goal_nudge_ok_spec (g : goal.GoalChainState) (o : goal.GoalStepOutcome)
    (p : goal.QuiescenceProbe) (h : goal.goal_nudge g p = ok (core.result.Result.Ok o)) :
      g.state = types.GoalState.Active ∧ goal.is_truly_quiescent p g.grace_ms = ok true ∧
      o.state.max_nudges = g.max_nudges ∧ o.state.current_index = g.current_index ∧
      o.state.nudges_sent.val = g.nudges_sent.val + 1 ∧
      o.state.nudges_sent.val ≤ o.state.max_nudges.val ∧
      ((o.state.nudges_sent.val < g.max_nudges.val ∧ o.state.state = types.GoalState.Active ∧
          o.action = types.GoalAction.SendNudge) ∨
        (o.state.nudges_sent.val = g.max_nudges.val ∧
          o.state.state = types.GoalState.Exhausted ∧
          o.action = types.GoalAction.EmitStalled)) := by
  unfold goal.goal_nudge at h
  obtain ⟨r0, hr0, h⟩ := result_bind_eq_ok h
  cases r0 with
  | Err e => simp [try_branch_err, from_residual_err] at h
  | Ok u =>
    cases u
    simp only [try_branch_ok, bind_ok] at h
    obtain ⟨r1, hr1, h⟩ := result_bind_eq_ok h
    cases r1 with
    | Err e => simp [try_branch_err, from_residual_err] at h
    | Ok u1 =>
      cases u1
      simp only [try_branch_ok, bind_ok] at h
      obtain ⟨r2, hr2, h⟩ := result_bind_eq_ok h
      cases r2 with
      | Err e => simp [try_branch_err, from_residual_err] at h
      | Ok u2 =>
        cases u2
        simp only [try_branch_ok, bind_ok] at h
        have hact := check_active_ok hr0
        have hq := check_quiescent_ok hr1
        have hns := check_nudges_ok hr2
        obtain ⟨nx, hnx, h⟩ := result_bind_eq_ok h
        have hnxv := uadd_ok_val hnx
        rw [u32_one_val] at hnxv
        by_cases hlt : nx < g.max_nudges
        · simp only [hlt, ↓reduceIte, Result.ok.injEq, core.result.Result.Ok.injEq] at h
          subst h
          simp only [UScalar.lt_equiv] at hlt
          refine ⟨hact, hq, rfl, rfl, hnxv, ?_, Or.inl ⟨hlt, rfl, rfl⟩⟩
          simp only
          omega
        · simp only [hlt, ↓reduceIte, Result.ok.injEq, core.result.Result.Ok.injEq] at h
          subst h
          simp only [UScalar.lt_equiv, not_lt] at hlt
          refine ⟨hact, hq, rfl, rfl, hnxv, ?_, Or.inr ⟨by simp only; omega, rfl, rfl⟩⟩
          simp only
          omega

/-- Progress: an `Active` chain with an in-range index and a satisfied predicate always advances
    (no stuck state). -/
private theorem goal_advance_exists (g : goal.GoalChainState)
    (ha : g.state = types.GoalState.Active) (hi : g.current_index.val < g.step_count.val) :
    ∃ o, goal.goal_advance g true = ok (core.result.Result.Ok o) := by
  rcases g with ⟨gs, ci, sc, ns, mn, gm⟩
  simp only at ha hi
  subst ha
  have hb : ci.val + (1#u32).val < 2 ^ UScalarTy.U32.numBits := by
    have hs := sc.hBounds
    simp [UScalarTy.numBits] at hs ⊢
    omega
  obtain ⟨nx, hnx, _⟩ := uadd_exists ci 1#u32 hb
  have hlt : ci < sc := by simpa using hi
  unfold goal.goal_advance
  simp only [goal.check_goal_active, goal.check_predicate, goal.check_index_in_range, hlt,
    ↓reduceIte, try_branch_ok, bind_ok, hnx]
  by_cases hc : nx < sc <;> simp only [hc, ↓reduceIte] <;> exact ⟨_, rfl⟩

/-- Progress: an `Active`, truly quiescent chain below its nudge budget always nudges. -/
private theorem goal_nudge_exists (g : goal.GoalChainState) (p : goal.QuiescenceProbe)
    (ha : g.state = types.GoalState.Active) (hq : goal.is_truly_quiescent p g.grace_ms = ok true)
    (hn : g.nudges_sent.val < g.max_nudges.val) :
    ∃ o, goal.goal_nudge g p = ok (core.result.Result.Ok o) := by
  rcases g with ⟨gs, ci, sc, ns, mn, gm⟩
  simp only at ha hq hn
  subst ha
  have hb : ns.val + (1#u32).val < 2 ^ UScalarTy.U32.numBits := by
    have hm := mn.hBounds
    simp [UScalarTy.numBits] at hm ⊢
    omega
  obtain ⟨nx, hnx, _⟩ := uadd_exists ns 1#u32 hb
  have hlt : ns < mn := by simpa using hn
  unfold goal.goal_nudge
  simp only [goal.check_goal_active, goal.check_quiescent, hq, bind_ok, ↓reduceIte,
    goal.check_nudges_in_range, hlt, try_branch_ok, hnx]
  by_cases hc : nx < mn <;> simp only [hc, ↓reduceIte] <;> exact ⟨_, rfl⟩

/-- `goal_set` validates `step_count`, `max_nudges`, `grace_ms >= 1`; `goal_advance` requires an
    `Active` chain and a satisfied predicate, then moves to the next step (resetting nudges) or
    completes the chain as `Satisfied` on the final step; `goal_nudge` requires an `Active` chain
    and True Quiescence, increments `nudges_sent` by exactly one, never exceeds `max_nudges`, and
    the `max_nudges`-th nudge exhausts the chain with `EmitStalled` (bounded termination).
    Progress is unconditional, not only a property of admitted steps: an `Active` chain with an
    in-range index and a satisfied predicate always advances (strictly increasing
    `current_index` or completing as `Satisfied`), and an `Active`, truly quiescent chain below
    `max_nudges` always nudges (`nudges_sent` grows by exactly one or the chain terminates as
    `Exhausted`), so every chain reaches `Satisfied` or `Exhausted` after at most
    `step_count` advances or `max_nudges` nudges per step. -/
theorem goal_chain_progress_and_termination (g g0 : goal.GoalChainState)
    (o : goal.GoalStepOutcome) (p : goal.QuiescenceProbe) (b : Bool) (n m : Std.U32)
    (gr : Std.U64) :
    (goal.goal_set n m gr = ok (core.result.Result.Ok g0) →
      1 ≤ n.val ∧ 1 ≤ m.val ∧ 1 ≤ gr.val ∧ g0.state = types.GoalState.Active ∧
      g0.current_index.val = 0 ∧ g0.nudges_sent.val = 0 ∧ g0.step_count = n ∧
      g0.max_nudges = m ∧ g0.grace_ms = gr) ∧
    (1 ≤ n.val → 1 ≤ m.val → 1 ≤ gr.val →
      ∃ g0', goal.goal_set n m gr = ok (core.result.Result.Ok g0') ∧
        g0'.state = types.GoalState.Active ∧
        g0'.current_index.val = 0 ∧ g0'.nudges_sent.val = 0 ∧
        g0'.step_count = n ∧ g0'.max_nudges = m ∧ g0'.grace_ms = gr) ∧
    ((n.val = 0 ∨ m.val = 0 ∨ gr.val = 0) →
      goal.goal_set n m gr = ok (core.result.Result.Err types.CoreError.InvalidGoalSpec)) ∧
    (g.state ≠ types.GoalState.Active →
      goal.goal_advance g b = ok (core.result.Result.Err types.CoreError.GoalNotActive) ∧
      goal.goal_nudge g p = ok (core.result.Result.Err types.CoreError.GoalNotActive)) ∧
    (g.state = types.GoalState.Active →
      goal.goal_advance g false =
        ok (core.result.Result.Err types.CoreError.GoalPredicateUnmet)) ∧
    (goal.goal_advance g b = ok (core.result.Result.Ok o) →
      g.state = types.GoalState.Active ∧ b = true ∧
      g.current_index.val < g.step_count.val ∧
      o.state.step_count = g.step_count ∧ o.state.nudges_sent.val = 0 ∧
      ((g.current_index.val + 1 < g.step_count.val ∧ o.state.state = types.GoalState.Active ∧
          o.state.current_index.val = g.current_index.val + 1 ∧
          o.action = types.GoalAction.AdvanceStep) ∨
        (g.current_index.val + 1 = g.step_count.val ∧
          o.state.state = types.GoalState.Satisfied ∧
          o.action = types.GoalAction.CompleteGoal))) ∧
    (goal.goal_nudge g p = ok (core.result.Result.Ok o) →
      g.state = types.GoalState.Active ∧ goal.is_truly_quiescent p g.grace_ms = ok true ∧
      o.state.max_nudges = g.max_nudges ∧ o.state.current_index = g.current_index ∧
      o.state.nudges_sent.val = g.nudges_sent.val + 1 ∧
      o.state.nudges_sent.val ≤ o.state.max_nudges.val ∧
      ((o.state.nudges_sent.val < g.max_nudges.val ∧ o.state.state = types.GoalState.Active ∧
          o.action = types.GoalAction.SendNudge) ∨
        (o.state.nudges_sent.val = g.max_nudges.val ∧
          o.state.state = types.GoalState.Exhausted ∧
          o.action = types.GoalAction.EmitStalled))) ∧
    (g.state = types.GoalState.Active → g.current_index.val < g.step_count.val →
      ∃ o, goal.goal_advance g true = ok (core.result.Result.Ok o) ∧
        o.state.step_count = g.step_count ∧ o.state.nudges_sent.val = 0 ∧
        ((g.current_index.val + 1 < g.step_count.val ∧ o.state.state = types.GoalState.Active ∧
            o.state.current_index.val = g.current_index.val + 1 ∧
            o.action = types.GoalAction.AdvanceStep) ∨
          (g.current_index.val + 1 = g.step_count.val ∧
            o.state.state = types.GoalState.Satisfied ∧
            o.action = types.GoalAction.CompleteGoal))) ∧
    (g.state = types.GoalState.Active → goal.is_truly_quiescent p g.grace_ms = ok true →
      g.nudges_sent.val < g.max_nudges.val →
      ∃ o, goal.goal_nudge g p = ok (core.result.Result.Ok o) ∧
        o.state.current_index = g.current_index ∧
        o.state.nudges_sent.val = g.nudges_sent.val + 1 ∧
        o.state.nudges_sent.val ≤ o.state.max_nudges.val ∧
        ((o.state.nudges_sent.val < g.max_nudges.val ∧ o.state.state = types.GoalState.Active ∧
            o.action = types.GoalAction.SendNudge) ∨
          (o.state.nudges_sent.val = g.max_nudges.val ∧
            o.state.state = types.GoalState.Exhausted ∧
            o.action = types.GoalAction.EmitStalled))) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, goal_advance_ok_spec g o b, goal_nudge_ok_spec g o p, ?_, ?_⟩
  · intro h
    unfold goal.goal_set at h
    obtain ⟨r0, hr0, h⟩ := result_bind_eq_ok h
    cases r0 with
    | Err e => simp [try_branch_err, from_residual_err] at h
    | Ok u =>
      cases u
      simp only [try_branch_ok, bind_ok] at h
      obtain ⟨r1, hr1, h⟩ := result_bind_eq_ok h
      cases r1 with
      | Err e => simp [try_branch_err, from_residual_err] at h
      | Ok u1 =>
        cases u1
        simp only [try_branch_ok, bind_ok] at h
        obtain ⟨r2, hr2, h⟩ := result_bind_eq_ok h
        cases r2 with
        | Err e => simp [try_branch_err, from_residual_err] at h
        | Ok u2 =>
          cases u2
          simp only [try_branch_ok, bind_ok, Result.ok.injEq, core.result.Result.Ok.injEq] at h
          subst h
          exact ⟨check_positive_u32_ok hr0, check_positive_u32_ok hr1,
            check_positive_grace_ok hr2, rfl, by simp, by simp, rfl, rfl, rfl⟩
  · intro hn hm hgr
    have hn0 : n ≠ 0#u32 := by intro hz; have : n.val = 0 := (by rw [hz]; rfl); omega
    have hm0 : m ≠ 0#u32 := by intro hz; have : m.val = 0 := (by rw [hz]; rfl); omega
    have hgr0 : gr ≠ 0#u64 := by intro hz; have : gr.val = 0 := (by rw [hz]; rfl); omega
    refine ⟨{
      state := types.GoalState.Active, current_index := 0#u32, step_count := n,
      nudges_sent := 0#u32, max_nudges := m, grace_ms := gr
    }, ?_, rfl, by simp, by simp, rfl, rfl, rfl⟩
    simp [goal.goal_set, goal.check_positive_u32, goal.check_positive_grace,
      hn0, hm0, hgr0, try_branch_ok]
  · intro hz
    rcases hz with hn | hm | hgr
    · have hn0 : n = 0#u32 := UScalar.eq_of_val_eq (by simpa using hn)
      simp [goal.goal_set, goal.check_positive_u32, hn0, try_branch_err, from_residual_err]
    · have hm0 : m = 0#u32 := UScalar.eq_of_val_eq (by simpa using hm)
      by_cases hn0 : n = 0#u32 <;>
        simp [goal.goal_set, goal.check_positive_u32, hn0, hm0,
          try_branch_ok, try_branch_err, from_residual_err]
    · have hgr0 : gr = 0#u64 := UScalar.eq_of_val_eq (by simpa using hgr)
      by_cases hn0 : n = 0#u32 <;> by_cases hm0 : m = 0#u32 <;>
        simp [goal.goal_set, goal.check_positive_u32, goal.check_positive_grace, hn0, hm0, hgr0,
          try_branch_ok, try_branch_err, from_residual_err]
  · intro hna
    rcases g with ⟨gs, ci, sc, ns, mn, gm⟩
    simp only at hna
    cases gs <;> simp_all [goal.goal_advance, goal.goal_nudge, goal.check_goal_active,
      try_branch_err, from_residual_err]
  · intro ha
    rcases g with ⟨gs, ci, sc, ns, mn, gm⟩
    simp only at ha
    subst ha
    simp [goal.goal_advance, goal.check_goal_active, goal.check_predicate, try_branch_ok,
      try_branch_err, from_residual_err]
  · intro ha hi
    obtain ⟨o', ho⟩ := goal_advance_exists g ha hi
    obtain ⟨_, _, _, h1, h2, h3⟩ := goal_advance_ok_spec g o' true ho
    exact ⟨o', ho, h1, h2, h3⟩
  · intro ha hq hn
    obtain ⟨o', ho⟩ := goal_nudge_exists g p ha hq hn
    obtain ⟨_, _, _, h1, h2, h3, h4⟩ := goal_nudge_ok_spec g o' p ho
    exact ⟨o', ho, h1, h2, h3, h4⟩

/-! ## 7. `quiescence_guard_soundness` (`HS-THM-007`) -/

/-- `is_truly_quiescent` holds iff the input is `Idle`, no background work runs, the session is
    not frozen, and the idle duration reached `grace_ms`; an `Active` goal refuses to nudge a
    non-quiescent session with `NotQuiescent`. -/
theorem quiescence_guard_soundness (p : goal.QuiescenceProbe) (gr : Std.U64)
    (g : goal.GoalChainState) :
    (goal.is_truly_quiescent p gr = ok true ↔
      p.input_state = types.InputState.Idle ∧ p.background_work.val = 0 ∧ p.frozen = false ∧
      gr.val ≤ p.elapsed_idle_ms.val) ∧
    (goal.is_truly_quiescent p gr = ok false ∨ goal.is_truly_quiescent p gr = ok true) ∧
    (g.state = types.GoalState.Active → goal.is_truly_quiescent p g.grace_ms = ok false →
      goal.goal_nudge g p = ok (core.result.Result.Err types.CoreError.NotQuiescent)) := by
  refine ⟨?_, ?_, ?_⟩
  · rcases p with ⟨i, bw, fr, el⟩
    by_cases hb : bw = 0#u32
    · subst hb
      cases i <;> cases fr <;> simp [goal.is_truly_quiescent]
    · have hbv : bw.val ≠ 0 := fun hv => hb (UScalar.eq_of_val_eq (by simpa using hv))
      cases i <;> cases fr <;> simp [goal.is_truly_quiescent, hb, hbv]
  · rcases p with ⟨i, bw, fr, el⟩
    by_cases hb : bw = 0#u32 <;> cases i <;> cases fr <;>
      simp [goal.is_truly_quiescent, hb]
    omega
  · intro ha hq
    rcases g with ⟨gs, ci, sc, ns, mn, gm⟩
    simp only at ha hq
    subst ha
    simp [goal.goal_nudge, goal.check_goal_active, goal.check_quiescent, hq, try_branch_ok,
      try_branch_err, from_residual_err]

/-! ## 8. `wakehook_dedup_and_once_safety` (`HS-THM-008`) -/

/-- A wake hook never fires while frozen, while wake hooks are disabled, on a non-matching event,
    or on an already delivered trigger key, and fires otherwise; `Failed` settlement leaves the
    hook untouched and never retires it; `Delivered` settlement records the trigger key (so the
    same key is deduplicated afterwards), increments `fired_count`, and retires exactly the
    `once` hooks; repeatable hooks are never retired. -/
theorem wakehook_dedup_and_once_safety (hk : hooks.WakeHookState) (bit : Std.U32)
    (key : Std.U64) (fr en : Bool) (oc : types.DeliveryOutcome) :
    (fr = true → hooks.evaluate_wake_hook hk bit key fr en = ok types.WakeDecision.Skip) ∧
    (en = false → hooks.evaluate_wake_hook hk bit key fr en = ok types.WakeDecision.Skip) ∧
    (hk.has_fired = true → hk.last_trigger_key = key →
      hooks.evaluate_wake_hook hk bit key fr en = ok types.WakeDecision.Skip) ∧
    (hooks.evaluate_wake_hook hk bit key fr en = ok types.WakeDecision.Fire ↔
      fr = false ∧ en = true ∧ (hk.event_mask &&& bit) ≠ 0#u32 ∧
      ¬ (hk.has_fired = true ∧ hk.last_trigger_key = key)) ∧
    hooks.settle_wake_hook hk key types.DeliveryOutcome.Failed =
      ok { state := hk, remove := false } ∧
    (∃ o, hooks.settle_wake_hook hk key types.DeliveryOutcome.Delivered = ok o ∧
      o.remove = hk.once ∧ o.state.has_fired = true ∧ o.state.last_trigger_key = key ∧
      o.state.once = hk.once ∧ o.state.event_mask = hk.event_mask ∧
      (hk.fired_count ≠ types.MAX_U32 → o.state.fired_count.val = hk.fired_count.val + 1) ∧
      hooks.evaluate_wake_hook o.state bit key fr en = ok types.WakeDecision.Skip) ∧
    (hk.once = false → ∀ o, hooks.settle_wake_hook hk key oc = ok o → o.remove = false) := by
  have hdup : ∀ h' : hooks.WakeHookState, h'.has_fired = true → h'.last_trigger_key = key →
      hooks.evaluate_wake_hook h' bit key fr en = ok types.WakeDecision.Skip := by
    intro h' hf hkey
    unfold hooks.evaluate_wake_hook
    cases fr <;> cases en <;> simp [hooks.is_duplicate_trigger, hf, hkey, lift]
  refine ⟨?_, ?_, hdup hk, ?_, ?_, ?_, ?_⟩
  · intro hfr
    simp [hooks.evaluate_wake_hook, hfr]
  · intro hen
    cases fr <;> simp [hooks.evaluate_wake_hook, hen]
  · unfold hooks.evaluate_wake_hook
    by_cases hm : (hk.event_mask &&& bit) = 0#u32
    · cases fr <;> cases en <;> simp [hm, lift]
    · cases hf : hk.has_fired <;> cases fr <;> cases en <;>
        simp [hm, hf, lift, hooks.is_duplicate_trigger]
  · simp [hooks.settle_wake_hook]
  · obtain ⟨z, hz, hzmax, hzinc⟩ := sat_inc_spec hk.fired_count
    refine ⟨_, by simp [hooks.settle_wake_hook, hz]; rfl, rfl, rfl, rfl, rfl, rfl, hzinc, ?_⟩
    exact hdup _ rfl rfl
  · intro honce o h
    obtain ⟨z, hz, _, _⟩ := sat_inc_spec hk.fired_count
    cases oc <;> simp [hooks.settle_wake_hook, hz, honce] at h <;> subst h <;> simp

/-! ## 9. `reminder_due_and_retention_soundness` (`HS-THM-009`) -/

private theorem compute_next_fire_spec {now secs v : Std.U64}
    (h : reminders.compute_next_fire_ms now secs = ok (core.result.Result.Ok v)) :
    v.val = now.val + secs.val * 1000 := by
  unfold reminders.compute_next_fire_ms at h
  obtain ⟨r0, _, h⟩ := result_bind_eq_ok h
  cases r0 with
  | Err e => simp [try_branch_err, from_residual_err] at h
  | Ok u =>
    simp only [try_branch_ok, bind_ok] at h
    obtain ⟨d, hd, h⟩ := result_bind_eq_ok h
    obtain ⟨r1, _, h⟩ := result_bind_eq_ok h
    cases r1 with
    | Err e => simp [try_branch_err, from_residual_err] at h
    | Ok u1 =>
      simp only [try_branch_ok, bind_ok] at h
      obtain ⟨w, hw, h⟩ := result_bind_eq_ok h
      simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at h
      subst h
      have hdv := umul_ok_val hd
      have hwv := uadd_ok_val hw
      rw [ms_per_sec_val] at hdv
      rw [hwv, hdv]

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

/-- Reminders never fire while disabled, frozen, or with reminders disabled; timed reminders fire
    iff they are due (`next_fire_ms <= now_ms`); event reminders fire iff the event matches;
    `Failed` settlement always retains the reminder unchanged; `Delivered` succeeds across all
    valid branches, retiring `once` (and non-event one-shot) reminders, re-arming periodic
    reminders at exactly `now_ms + every_secs * 1000` (failing closed with `TimestampOverflow`
    instead of wrapping), and retaining repeatable event reminders. -/
theorem reminder_due_and_retention_soundness (r : reminders.ReminderState) (now : Std.U64)
    (bit : Std.U32) (fr en : Bool) (o : reminders.ReminderSettleOutcome) :
    ((r.enabled = false ∨ fr = true ∨ en = false) →
      reminders.evaluate_reminder_time r now fr en = ok types.ReminderDecision.Skip ∧
      reminders.evaluate_reminder_event r bit fr en = ok types.ReminderDecision.Skip) ∧
    (reminders.evaluate_reminder_time r now fr en = ok types.ReminderDecision.Fire ↔
      r.enabled = true ∧ fr = false ∧ en = true ∧
      (0 < r.every_secs.val ∨ 0 < r.after_secs.val) ∧ r.next_fire_ms.val ≤ now.val) ∧
    (reminders.evaluate_reminder_event r bit fr en = ok types.ReminderDecision.Fire ↔
      r.enabled = true ∧ fr = false ∧ en = true ∧ (r.trigger_event_bit &&& bit) ≠ 0#u32) ∧
    reminders.settle_reminder r now types.DeliveryOutcome.Failed =
      ok (core.result.Result.Ok { state := r, remove := false }) ∧
    (reminders.settle_reminder r now types.DeliveryOutcome.Delivered =
        ok (core.result.Result.Ok o) → r.once = true → o.remove = true) ∧
    (r.once = true →
      ∃ o', reminders.settle_reminder r now types.DeliveryOutcome.Delivered =
          ok (core.result.Result.Ok o') ∧
        o'.remove = true ∧ o'.state.next_fire_ms = r.next_fire_ms) ∧
    (reminders.settle_reminder r now types.DeliveryOutcome.Delivered =
        ok (core.result.Result.Ok o) → r.once = false → 0 < r.every_secs.val →
      o.remove = false ∧ o.state.next_fire_ms.val = now.val + r.every_secs.val * 1000) ∧
    (r.once = false → 0 < r.every_secs.val →
      now.val + r.every_secs.val * 1000 ≤ types.MAX_U64.val →
      ∃ o', reminders.settle_reminder r now types.DeliveryOutcome.Delivered =
          ok (core.result.Result.Ok o') ∧
        o'.remove = false ∧ o'.state.next_fire_ms.val = now.val + r.every_secs.val * 1000) ∧
    (r.once = false → 0 < r.every_secs.val →
      types.MAX_U64.val < now.val + r.every_secs.val * 1000 →
      reminders.settle_reminder r now types.DeliveryOutcome.Delivered =
        ok (core.result.Result.Err types.CoreError.TimestampOverflow)) ∧
    (r.once = false → r.every_secs.val = 0 → r.trigger_event_bit ≠ 0#u32 →
      ∃ o', reminders.settle_reminder r now types.DeliveryOutcome.Delivered =
          ok (core.result.Result.Ok o') ∧
        o'.remove = false ∧ o'.state.enabled = r.enabled ∧ o'.state.once = r.once ∧
        o'.state.trigger_event_bit = r.trigger_event_bit ∧
        o'.state.every_secs = r.every_secs) ∧
    (r.once = false → r.every_secs.val = 0 → r.trigger_event_bit = 0#u32 →
      ∃ o', reminders.settle_reminder r now types.DeliveryOutcome.Delivered =
          ok (core.result.Result.Ok o') ∧
        o'.remove = true ∧ o'.state.next_fire_ms = r.next_fire_ms) := by
  have hev0 : ∀ x : Std.U64, (x > 0#u64) ↔ 0 < x.val := by
    intro x; simp
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro hg
    rcases hg with he | hf | hen
    · simp [reminders.evaluate_reminder_time, reminders.evaluate_reminder_event,
        reminders.reminder_gates_open, he]
    · cases hre : r.enabled <;>
        simp [reminders.evaluate_reminder_time, reminders.evaluate_reminder_event,
          reminders.reminder_gates_open, hre, hf]
    · cases hre : r.enabled <;> cases fr <;>
        simp [reminders.evaluate_reminder_time, reminders.evaluate_reminder_event,
          reminders.reminder_gates_open, hre, hen]
  · cases hre : r.enabled <;> cases fr <;> cases en
    all_goals
      simp [reminders.evaluate_reminder_time, reminders.reminder_gates_open,
        reminders.is_timed_reminder, hre]
    split_ifs <;> simp_all
  · cases hre : r.enabled <;> cases fr <;> cases en <;>
      simp [reminders.evaluate_reminder_event, reminders.reminder_gates_open, hre, lift]
  · simp [reminders.settle_reminder]
  · intro h ho
    obtain ⟨z, hz, _, _⟩ := sat_inc_spec r.fired_count
    simp [reminders.settle_reminder, reminders.settle_delivered, ho, reminders.with_fired,
      hz] at h
    subst h
    rfl
  · intro ho
    obtain ⟨z, hz, _, _⟩ := sat_inc_spec r.fired_count
    refine ⟨{ state := { r with fired_count := z }, remove := true }, ?_, rfl, rfl⟩
    simp [reminders.settle_reminder, reminders.settle_delivered, ho, reminders.with_fired, hz]
  · intro h ho hpos
    have hgt : r.every_secs > 0#u64 := (hev0 _).mpr hpos
    simp only [reminders.settle_reminder, reminders.settle_delivered, ho, hgt, Bool.false_eq_true,
      ↓reduceIte] at h
    obtain ⟨r0, hr0, h⟩ := result_bind_eq_ok h
    cases r0 with
    | Err e => simp [try_branch_err, from_residual_err] at h
    | Ok v =>
      simp only [try_branch_ok, bind_ok] at h
      obtain ⟨z, hz, _, _⟩ := sat_inc_spec r.fired_count
      simp [reminders.with_fired, hz] at h
      subst h
      exact ⟨rfl, compute_next_fire_spec hr0⟩
  · intro ho hpos hno
    have hgt : r.every_secs > 0#u64 := (hev0 _).mpr hpos
    obtain ⟨nxt, hnxt, hnv⟩ := compute_next_fire_exists hno
    obtain ⟨z, hz, _, _⟩ := sat_inc_spec r.fired_count
    refine ⟨{ state := { r with next_fire_ms := nxt, fired_count := z }, remove := false },
      ?_, rfl, hnv⟩
    simp [reminders.settle_reminder, reminders.settle_delivered, ho, hgt, hnxt,
      reminders.with_fired, hz, try_branch_ok]
  · intro ho hpos hov
    have hgt : r.every_secs > 0#u64 := (hev0 _).mpr hpos
    simp [reminders.settle_reminder, reminders.settle_delivered, ho, hgt,
      compute_next_fire_overflow hov, try_branch_err, from_residual_err]
  · intro ho hz0 hbit
    have hng : ¬ (r.every_secs > 0#u64) := by
      rw [hev0]; omega
    obtain ⟨z, hz, _, _⟩ := sat_inc_spec r.fired_count
    refine ⟨{ state := { r with fired_count := z }, remove := false }, ?_, rfl, rfl, rfl, rfl, rfl⟩
    simp [reminders.settle_reminder, reminders.settle_delivered, ho, hng, reminders.with_fired,
      hz, reminders.is_event_reminder, hbit]
  · intro ho hz0 hbit
    have hng : ¬ (r.every_secs > 0#u64) := by
      rw [hev0]; omega
    obtain ⟨z, hz, _, _⟩ := sat_inc_spec r.fired_count
    refine ⟨{ state := { r with fired_count := z }, remove := true }, ?_, rfl, rfl⟩
    simp [reminders.settle_reminder, reminders.settle_delivered, ho, hng, reminders.with_fired,
      hz, reminders.is_event_reminder, hbit]

/-! ## Interactive delivery liveness, self-heal, and starvation theorems (`FSPEC-001`) -/

private theorem starvation_warn_val : interactive.STARVATION_WARN_MS.val = 60000 := by
  unfold interactive.STARVATION_WARN_MS; decide

private theorem starvation_critical_val : interactive.STARVATION_CRITICAL_MS.val = 180000 := by
  unfold interactive.STARVATION_CRITICAL_MS; decide

private theorem classify_queue_health_total (age : Option Std.U64) :
    ∃ h, interactive.classify_queue_health age = ok h := by
  unfold interactive.classify_queue_health
  cases age with
  | none => exact ⟨interactive.QueueHealth.Clear, rfl⟩
  | some a =>
    dsimp only
    split_ifs
    · exact ⟨interactive.QueueHealth.Starved, rfl⟩
    · exact ⟨interactive.QueueHealth.Warning, rfl⟩
    · exact ⟨interactive.QueueHealth.Clear, rfl⟩

private theorem pty_preconditions_met_spec (p : interactive.InteractiveProbe) :
    interactive.pty_preconditions_met p =
      ok (p.host_available && p.claim_available && p.eligible_batch_due &&
          p.auto_delivery && (p.wait_subscribers == 0#u32) && !p.attach_input_cooling_down) := by
  unfold interactive.pty_preconditions_met
  cases p.host_available <;> cases p.claim_available <;> cases p.eligible_batch_due <;>
    cases p.auto_delivery <;> by_cases hw : p.wait_subscribers = 0#u32 <;>
    cases p.attach_input_cooling_down <;> simp [hw]

private theorem admit_delivery_total (g : fence.SessionGuardState) :
    ∃ r, fence.admit_delivery g = ok r := by
  cases hs : g.security_stopped <;> cases hi : g.input_state <;> cases hst : g.stop_requested <;>
    cases hf : g.frozen <;> cases hfn : g.fence <;>
    exact ⟨_, by
      simp [fence.admit_delivery, fence.check_not_security_stopped, fence.is_security_latched,
        fence.check_not_stop_requested, fence.check_not_frozen, fence.check_fence_open,
        fence.check_input_idle, hs, hi, hst, hf, hfn,
        try_branch_ok, try_branch_err, from_residual_err]; rfl⟩

private theorem heal_busy_to_idle_total (g : fence.SessionGuardState) :
    ∃ r, interactive.heal_busy_to_idle g = ok r := by
  cases hs : g.security_stopped <;> cases hi : g.input_state <;> cases hst : g.stop_requested <;>
    cases hf : g.frozen <;> cases hfn : g.fence <;>
    exact ⟨_, by
      simp [interactive.heal_busy_to_idle, fence.set_input_state, fence.check_not_security_stopped,
        fence.is_security_latched, fence.check_not_unknown_to_idle, fence.with_input_state,
        fence.admit_delivery, fence.check_not_stop_requested, fence.check_not_frozen,
        fence.check_fence_open, fence.check_input_idle, hs, hi, hst, hf, hfn,
        try_branch_ok, try_branch_err, from_residual_err]; rfl⟩

private theorem decide_pty_action_total (p : interactive.InteractiveProbe) :
    ∃ a, interactive.decide_pty_action p = ok a := by
  unfold interactive.decide_pty_action
  rw [pty_preconditions_met_spec p]
  simp only [bind_ok]
  split
  · cases p.oldest_pending_age_ms with
    | none => exact ⟨interactive.PtyAction.Hold, rfl⟩
    | some _ =>
      obtain ⟨r, hr⟩ := admit_delivery_total p.guard
      rw [hr]
      simp only [bind_ok]
      cases r with
      | Ok _ =>
        cases p.child_authority <;> cases p.prompt <;> exact ⟨_, by simp; rfl⟩
      | Err _ =>
        cases p.child_authority <;> cases p.prompt
        · exact ⟨interactive.PtyAction.Hold, by simp⟩
        · exact ⟨interactive.PtyAction.Hold, by simp⟩
        · exact ⟨interactive.PtyAction.Hold, by simp⟩
        · obtain ⟨r1, hr1⟩ := heal_busy_to_idle_total p.guard
          cases r1 with
          | Ok _ => exact ⟨interactive.PtyAction.SelfHealIdleAndDeliver, by simp [hr1]⟩
          | Err _ => exact ⟨interactive.PtyAction.Hold, by simp [hr1]⟩
        · exact ⟨interactive.PtyAction.Hold, by simp⟩
        · exact ⟨interactive.PtyAction.Hold, by simp⟩
        · exact ⟨interactive.PtyAction.Hold, by simp⟩
        · exact ⟨interactive.PtyAction.Hold, by simp⟩
        · exact ⟨interactive.PtyAction.Hold, by simp⟩
        · exact ⟨interactive.PtyAction.Hold, by simp⟩
        · exact ⟨interactive.PtyAction.Hold, by simp⟩
        · exact ⟨interactive.PtyAction.Hold, by simp⟩
  · exact ⟨interactive.PtyAction.Hold, rfl⟩

private theorem pty_preconditions_true_iff (p : interactive.InteractiveProbe) :
    interactive.pty_preconditions_met p = ok true ↔
      p.host_available = true ∧ p.claim_available = true ∧ p.eligible_batch_due = true ∧
      p.auto_delivery = true ∧ p.wait_subscribers = 0#u32 ∧ p.attach_input_cooling_down = false := by
  rw [pty_preconditions_met_spec p]
  simp [Bool.and_eq_true, beq_iff_eq, and_assoc]

private theorem pty_preconditions_total (p : interactive.InteractiveProbe) :
    ∃ b, interactive.pty_preconditions_met p = ok b :=
  ⟨_, pty_preconditions_met_spec p⟩

/-- Astra Group 1: `decide_interactive` is total on all probes, satisfies exact `iff`
    specifications for both `DeliverNow` and `SelfHealIdleAndDeliver`, preserves every
    non-input field across `heal_busy_to_idle`, and admits concrete non-vacuous witnesses
    for both actionable constructors (so a `Hold`-only stub fails the proof). -/
theorem interactive_decision_totality_and_exact_admission (p : interactive.InteractiveProbe)
    (d : interactive.InteractiveDecision) (g healed : fence.SessionGuardState) :
    (∃ d0, interactive.decide_interactive p = ok d0) ∧
    (interactive.decide_interactive p = ok d →
      (d.action = interactive.PtyAction.DeliverNow ↔
        (∃ a, p.oldest_pending_age_ms = some a) ∧
        p.host_available = true ∧
        p.claim_available = true ∧
        p.eligible_batch_due = true ∧
        p.auto_delivery = true ∧
        p.wait_subscribers = 0#u32 ∧
        p.attach_input_cooling_down = false ∧
        fence.admit_delivery p.guard = ok (core.result.Result.Ok ()) ∧
        (p.child_authority = interactive.ChildAuthority.AbsentOrExpired ∨
          p.child_authority = interactive.ChildAuthority.AllowsIdle) ∧
        (p.prompt = interactive.PromptEvidence.CurrentReady ∨
          p.prompt = interactive.PromptEvidence.StableReady))) ∧
    (interactive.decide_interactive p = ok d →
      (d.action = interactive.PtyAction.SelfHealIdleAndDeliver ↔
        (∃ a, p.oldest_pending_age_ms = some a) ∧
        p.host_available = true ∧
        p.claim_available = true ∧
        p.eligible_batch_due = true ∧
        p.auto_delivery = true ∧
        p.wait_subscribers = 0#u32 ∧
        p.attach_input_cooling_down = false ∧
        p.guard.input_state = types.InputState.Busy ∧
        p.guard.fence = types.Fence.Open ∧
        p.guard.frozen = false ∧
        p.guard.stop_requested = false ∧
        p.guard.security_stopped = false ∧
        p.child_authority = interactive.ChildAuthority.AbsentOrExpired ∧
        p.prompt = interactive.PromptEvidence.StableReady)) ∧
    (interactive.heal_busy_to_idle g = ok (core.result.Result.Ok healed) ↔
      g.input_state = types.InputState.Busy ∧
      g.fence = types.Fence.Open ∧
      g.frozen = false ∧
      g.stop_requested = false ∧
      g.security_stopped = false ∧
      healed = { g with input_state := types.InputState.Idle }) ∧
    (∃ p1 d1, interactive.decide_interactive p1 = ok d1 ∧
      d1.action = interactive.PtyAction.DeliverNow) ∧
    (∃ p2 d2, interactive.decide_interactive p2 = ok d2 ∧
      d2.action = interactive.PtyAction.SelfHealIdleAndDeliver) := by
  have hheal_iff : ∀ gr ho : fence.SessionGuardState,
      interactive.heal_busy_to_idle gr = ok (core.result.Result.Ok ho) ↔
        gr.input_state = types.InputState.Busy ∧
        gr.fence = types.Fence.Open ∧
        gr.frozen = false ∧
        gr.stop_requested = false ∧
        gr.security_stopped = false ∧
        ho = { gr with input_state := types.InputState.Idle } := by
    intro gr ho
    rcases gr with ⟨f, pf, i, a, fr, st, se⟩
    cases i <;> cases se <;> cases st <;> cases fr <;> cases f <;>
      simp [interactive.heal_busy_to_idle, fence.set_input_state, fence.check_not_security_stopped,
        fence.is_security_latched, fence.check_not_unknown_to_idle, fence.with_input_state,
        fence.admit_delivery, fence.check_not_stop_requested, fence.check_not_frozen,
        fence.check_fence_open, fence.check_input_idle,
        try_branch_ok, try_branch_err, from_residual_err]
    exact eq_comm
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · obtain ⟨h, hh⟩ := classify_queue_health_total p.oldest_pending_age_ms
    obtain ⟨a, ha⟩ := decide_pty_action_total p
    exact ⟨{ action := a, health := h }, by simp [interactive.decide_interactive, hh, ha]⟩
  · intro hd
    obtain ⟨qh, hqh⟩ := classify_queue_health_total p.oldest_pending_age_ms
    simp only [interactive.decide_interactive, hqh, bind_ok] at hd
    obtain ⟨pa, hpa, hdeq⟩ := result_bind_eq_ok hd
    simp only [Result.ok.injEq] at hdeq
    have hact : d.action = pa := by rw [← hdeq]
    rw [hact]
    unfold interactive.decide_pty_action at hpa
    obtain ⟨b, hb⟩ := pty_preconditions_total p
    rw [hb] at hpa
    simp only [bind_ok] at hpa
    cases b with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, Result.ok.injEq] at hpa
      subst hpa
      constructor
      · intro h; cases h
      · intro ⟨_, h1, h2, h3, h4, h5, h6, _⟩
        have ht := (pty_preconditions_true_iff p).mpr ⟨h1, h2, h3, h4, h5, h6⟩
        rw [hb] at ht; simp at ht
    | true =>
      obtain ⟨hha, hca, heb, had, hws, hcd⟩ := (pty_preconditions_true_iff p).mp hb
      simp only [↓reduceIte] at hpa
      cases hage : p.oldest_pending_age_ms with
      | none =>
        simp only [hage, Result.ok.injEq] at hpa
        subst hpa
        simp
      | some a =>
        simp only [hage] at hpa
        obtain ⟨r, hr⟩ := admit_delivery_total p.guard
        rw [hr] at hpa
        simp only [bind_ok] at hpa
        cases r with
        | Ok u =>
          cases u
          cases hauth : p.child_authority <;> cases hpr : p.prompt <;>
            simp only [hauth, hpr, bind_ok, ↓reduceIte, Bool.false_eq_true, Result.ok.injEq] at hpa <;>
            (subst hpa; simp_all)
        | Err e =>
          cases hauth : p.child_authority <;> cases hpr : p.prompt
          all_goals
            try
              simp only [hauth, hpr, bind_ok, Bool.false_eq_true, ↓reduceIte, Result.ok.injEq] at hpa
              subst hpa
              simp [hr]
          obtain ⟨r1, hr1⟩ := heal_busy_to_idle_total p.guard
          cases r1 <;>
            simp only [hauth, hpr, hr1, bind_ok, ↓reduceIte, Result.ok.injEq] at hpa <;>
            (subst hpa; simp [hr])
  · intro hd
    obtain ⟨qh, hqh⟩ := classify_queue_health_total p.oldest_pending_age_ms
    simp only [interactive.decide_interactive, hqh, bind_ok] at hd
    obtain ⟨pa, hpa, hdeq⟩ := result_bind_eq_ok hd
    simp only [Result.ok.injEq] at hdeq
    have hact : d.action = pa := by rw [← hdeq]
    rw [hact]
    unfold interactive.decide_pty_action at hpa
    obtain ⟨b, hb⟩ := pty_preconditions_total p
    rw [hb] at hpa
    simp only [bind_ok] at hpa
    cases b with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, Result.ok.injEq] at hpa
      subst hpa
      constructor
      · intro h; cases h
      · intro ⟨_, h1, h2, h3, h4, h5, h6, _⟩
        have ht := (pty_preconditions_true_iff p).mpr ⟨h1, h2, h3, h4, h5, h6⟩
        rw [hb] at ht; simp at ht
    | true =>
      obtain ⟨hha, hca, heb, had, hws, hcd⟩ := (pty_preconditions_true_iff p).mp hb
      simp only [↓reduceIte] at hpa
      cases hage : p.oldest_pending_age_ms with
      | none =>
        simp only [hage, Result.ok.injEq] at hpa
        subst hpa
        simp
      | some a =>
        simp only [hage] at hpa
        obtain ⟨r, hr⟩ := admit_delivery_total p.guard
        rw [hr] at hpa
        simp only [bind_ok] at hpa
        cases r with
        | Ok u =>
          cases u
          have hidle : p.guard.input_state = types.InputState.Idle :=
            (fence_delivery_safety p.guard).1.mp hr |>.2.2.2.2
          cases hauth : p.child_authority <;> cases hpr : p.prompt <;>
            simp only [hauth, hpr, bind_ok, ↓reduceIte, Bool.false_eq_true, Result.ok.injEq] at hpa <;>
            (subst hpa; simp [hidle])
        | Err e =>
          cases hauth : p.child_authority <;> cases hpr : p.prompt
          all_goals
            try
              simp only [hauth, hpr, bind_ok, Bool.false_eq_true, ↓reduceIte, Result.ok.injEq] at hpa
              subst hpa
              simp_all
          obtain ⟨r1, hr1⟩ := heal_busy_to_idle_total p.guard
          cases r1 with
          | Ok h' =>
            simp only [hauth, hpr, hr1, bind_ok, ↓reduceIte, Result.ok.injEq] at hpa
            subst hpa
            obtain ⟨hbusy, hopen, hfr, hst, hse, _⟩ := (hheal_iff p.guard h').mp hr1
            exact ⟨fun _ => ⟨⟨a, rfl⟩, hha, hca, heb, had, hws, hcd, hbusy, hopen, hfr, hst, hse,
              rfl, rfl⟩, fun _ => rfl⟩
          | Err e1 =>
            simp only [hauth, hpr, hr1, bind_ok, ↓reduceIte, Result.ok.injEq] at hpa
            subst hpa
            constructor
            · intro h; cases h
            · intro ⟨_, _, _, _, _, _, _, hbusy, hopen, hfr, hst, hse, _, _⟩
              have hok := (hheal_iff p.guard
                { p.guard with input_state := types.InputState.Idle }).mpr
                ⟨hbusy, hopen, hfr, hst, hse, rfl⟩
              rw [hok] at hr1
              simp at hr1
  · exact hheal_iff g healed
  · refine ⟨{
      guard := {
        fence := types.Fence.Open, pre_freeze_fence := types.Fence.Open,
        input_state := types.InputState.Idle, access_mode := types.AccessMode.Local,
        frozen := false, stop_requested := false, security_stopped := false
      },
      oldest_pending_age_ms := some 1000#u64, wait_subscribers := 0#u32,
      auto_delivery := true, attach_input_cooling_down := false,
      host_available := true, claim_available := true, eligible_batch_due := true,
      child_authority := interactive.ChildAuthority.AbsentOrExpired,
      prompt := interactive.PromptEvidence.CurrentReady
    }, { action := interactive.PtyAction.DeliverNow, health := interactive.QueueHealth.Clear },
    ?_, rfl⟩
    simp [interactive.decide_interactive, interactive.classify_queue_health,
      interactive.STARVATION_CRITICAL_MS, interactive.STARVATION_WARN_MS,
      interactive.decide_pty_action, interactive.pty_preconditions_met,
      fence.admit_delivery, fence.check_not_security_stopped, fence.is_security_latched,
      fence.check_not_stop_requested, fence.check_not_frozen, fence.check_fence_open,
      fence.check_input_idle, try_branch_ok]
  · refine ⟨{
      guard := {
        fence := types.Fence.Open, pre_freeze_fence := types.Fence.Open,
        input_state := types.InputState.Busy, access_mode := types.AccessMode.Local,
        frozen := false, stop_requested := false, security_stopped := false
      },
      oldest_pending_age_ms := some 1000#u64, wait_subscribers := 0#u32,
      auto_delivery := true, attach_input_cooling_down := false,
      host_available := true, claim_available := true, eligible_batch_due := true,
      child_authority := interactive.ChildAuthority.AbsentOrExpired,
      prompt := interactive.PromptEvidence.StableReady
    }, { action := interactive.PtyAction.SelfHealIdleAndDeliver, health := interactive.QueueHealth.Clear },
    ?_, rfl⟩
    simp [interactive.decide_interactive, interactive.classify_queue_health,
      interactive.STARVATION_CRITICAL_MS, interactive.STARVATION_WARN_MS,
      interactive.decide_pty_action, interactive.pty_preconditions_met,
      interactive.heal_busy_to_idle, fence.set_input_state, fence.with_input_state,
      fence.check_not_unknown_to_idle, fence.admit_delivery,
      fence.check_not_security_stopped, fence.is_security_latched,
      fence.check_not_stop_requested, fence.check_not_frozen, fence.check_fence_open,
      fence.check_input_idle, try_branch_ok]

/-- Astra Group 2: every hard guard (`security_stopped`, `SecurityStop`, `stop_requested`,
    `frozen`, `Fence.Held`, `Fence.Unknown`, active cooldown, `wait_only`, or active waiters)
    forces `PtyAction.Hold` even at maximum queue age with `StableReady`; `Draft`, `Approval`,
    `Unknown`, `SecurityStop`, and `Idle` can never take the `SelfHealIdleAndDeliver` edge. -/
theorem interactive_guard_refusal_and_non_heal_safety (p : interactive.InteractiveProbe)
    (d : interactive.InteractiveDecision) (g : fence.SessionGuardState) :
    (interactive.decide_interactive p = ok d →
      (p.guard.security_stopped = true ∨
       p.guard.input_state = types.InputState.SecurityStop ∨
       p.guard.stop_requested = true ∨
       p.guard.frozen = true ∨
       p.guard.fence = types.Fence.Held ∨
       p.guard.fence = types.Fence.Unknown ∨
       p.attach_input_cooling_down = true ∨
       p.auto_delivery = false ∨
       p.wait_subscribers ≠ 0#u32) →
      d.action = interactive.PtyAction.Hold) ∧
    ((g.input_state = types.InputState.Draft ∨
      g.input_state = types.InputState.Approval ∨
      g.input_state = types.InputState.Unknown ∨
      g.input_state = types.InputState.SecurityStop ∨
      g.input_state = types.InputState.Idle) →
      interactive.heal_busy_to_idle g = ok (core.result.Result.Err types.CoreError.InputIneligible)) ∧
    (interactive.decide_interactive p = ok d →
      (p.guard.input_state = types.InputState.Draft ∨
       p.guard.input_state = types.InputState.Approval ∨
       p.guard.input_state = types.InputState.Unknown) →
      d.action = interactive.PtyAction.Hold) := by
  refine ⟨?_, ?_, ?_⟩
  · intro hd hblk
    have hspec := interactive_decision_totality_and_exact_admission p d g g
    cases hact : d.action with
    | Hold => rfl
    | DeliverNow =>
      have hdn := (hspec.2.1 hd).mp hact
      obtain ⟨hfence, hfrozen, hstop, hsec, hinput⟩ :=
        (fence_delivery_safety p.guard).1.mp hdn.2.2.2.2.2.2.2.1
      rcases hblk with h | h | h | h | h | h | h | h | h
      · exact absurd h (by simp [hsec])
      · exact absurd h (by simp [hinput])
      · exact absurd h (by simp [hstop])
      · exact absurd h (by simp [hfrozen])
      · exact absurd h (by simp [hfence])
      · exact absurd h (by simp [hfence])
      · exact absurd h (by simp [hdn.2.2.2.2.2.2.1])
      · exact absurd h (by simp [hdn.2.2.2.2.1])
      · exact absurd hdn.2.2.2.2.2.1 h
    | SelfHealIdleAndDeliver =>
      have hsh := (hspec.2.2.1 hd).mp hact
      obtain ⟨_, _, _, _, had, hws, hcd, hbusy, hfence, hfrozen, hstop, hsec, _, _⟩ := hsh
      rcases hblk with h | h | h | h | h | h | h | h | h
      · exact absurd h (by simp [hsec])
      · exact absurd h (by simp [hbusy])
      · exact absurd h (by simp [hstop])
      · exact absurd h (by simp [hfrozen])
      · exact absurd h (by simp [hfence])
      · exact absurd h (by simp [hfence])
      · exact absurd h (by simp [hcd])
      · exact absurd h (by simp [had])
      · exact absurd hws h
  · intro hi
    rcases hi with h | h | h | h | h <;> simp [interactive.heal_busy_to_idle, h]
  · intro hd hi
    have hspec := interactive_decision_totality_and_exact_admission p d g g
    cases hact : d.action with
    | Hold => rfl
    | DeliverNow =>
      have hadm := (fence_delivery_safety p.guard).1.mp ((hspec.2.1 hd).mp hact).2.2.2.2.2.2.2.1
      rcases hi with h | h | h <;> simp [hadm.2.2.2.2] at h
    | SelfHealIdleAndDeliver =>
      have hbusy := ((hspec.2.2.1 hd).mp hact).2.2.2.2.2.2.2.1
      rcases hi with h | h | h <;> simp [hbusy] at h

/-- Astra Group 3: `QueueHealth` depends solely on `oldest_pending_age_ms` with exact inclusive
    thresholds (`Clear < 60000`, `Warning [60000, 180000)`, `Starved >= 180000`), verified at
    exact boundary witnesses `59999 / 60000 / 179999 / 180000` and with a simultaneous
    `(DeliverNow, Starved)` witness proving delivery attempts never mask starvation. -/
theorem queue_health_exact_thresholds_and_starvation_orthogonality
    (p : interactive.InteractiveProbe) (d : interactive.InteractiveDecision)
    (age : Option Std.U64) :
    (interactive.classify_queue_health age = ok interactive.QueueHealth.Starved ↔
      ∃ a, age = some a ∧ 180000 ≤ a.val) ∧
    (interactive.classify_queue_health age = ok interactive.QueueHealth.Warning ↔
      ∃ a, age = some a ∧ 60000 ≤ a.val ∧ a.val < 180000) ∧
    (interactive.classify_queue_health age = ok interactive.QueueHealth.Clear ↔
      age = none ∨ ∃ a, age = some a ∧ a.val < 60000) ∧
    (interactive.decide_interactive p = ok d →
      (d.health = interactive.QueueHealth.Starved ↔
        ∃ a, p.oldest_pending_age_ms = some a ∧ 180000 ≤ a.val) ∧
      (d.health = interactive.QueueHealth.Warning ↔
        ∃ a, p.oldest_pending_age_ms = some a ∧ 60000 ≤ a.val ∧ a.val < 180000) ∧
      (d.health = interactive.QueueHealth.Clear ↔
        p.oldest_pending_age_ms = none ∨ ∃ a, p.oldest_pending_age_ms = some a ∧ a.val < 60000)) ∧
    interactive.classify_queue_health none = ok interactive.QueueHealth.Clear ∧
    interactive.classify_queue_health (some 59999#u64) = ok interactive.QueueHealth.Clear ∧
    interactive.classify_queue_health (some 60000#u64) = ok interactive.QueueHealth.Warning ∧
    interactive.classify_queue_health (some 179999#u64) = ok interactive.QueueHealth.Warning ∧
    interactive.classify_queue_health (some 180000#u64) = ok interactive.QueueHealth.Starved ∧
    (∃ ps ds, interactive.decide_interactive ps = ok ds ∧
      ds.action = interactive.PtyAction.DeliverNow ∧
      ds.health = interactive.QueueHealth.Starved) := by
  have hge_crit : ∀ a : Std.U64, (a ≥ interactive.STARVATION_CRITICAL_MS) ↔ 180000 ≤ a.val := by
    intro a; simp [starvation_critical_val]
  have hge_warn : ∀ a : Std.U64, (a ≥ interactive.STARVATION_WARN_MS) ↔ 60000 ≤ a.val := by
    intro a; simp [starvation_warn_val]
  have hstarved : ∀ o : Option Std.U64,
      interactive.classify_queue_health o = ok interactive.QueueHealth.Starved ↔
      ∃ a, o = some a ∧ 180000 ≤ a.val := by
    intro o; cases o with
    | none => simp [interactive.classify_queue_health]
    | some a =>
      unfold interactive.classify_queue_health
      dsimp only
      split_ifs with h1 h2
      · simp [(hge_crit a).mp h1]
      · have h1' : a.val < 180000 := by have := mt (hge_crit a).mpr h1; omega
        simp; omega
      · have h1' : a.val < 180000 := by have := mt (hge_crit a).mpr h1; omega
        simp; omega
  have hwarn : ∀ o : Option Std.U64,
      interactive.classify_queue_health o = ok interactive.QueueHealth.Warning ↔
      ∃ a, o = some a ∧ 60000 ≤ a.val ∧ a.val < 180000 := by
    intro o; cases o with
    | none => simp [interactive.classify_queue_health]
    | some a =>
      unfold interactive.classify_queue_health
      dsimp only
      split_ifs with h1 h2
      · have h1' := (hge_crit a).mp h1; simp; omega
      · have h1' : a.val < 180000 := by
          have := mt (hge_crit a).mpr h1; omega
        have h2' := (hge_warn a).mp h2
        simp [h1', h2']
      · simp; intro h2'; exact absurd ((hge_warn a).mpr h2') h2
  have hclear : ∀ o : Option Std.U64,
      interactive.classify_queue_health o = ok interactive.QueueHealth.Clear ↔
      o = none ∨ ∃ a, o = some a ∧ a.val < 60000 := by
    intro o; cases o with
    | none => simp [interactive.classify_queue_health]
    | some a =>
      unfold interactive.classify_queue_health
      dsimp only
      split_ifs with h1 h2
      · have h1' := (hge_crit a).mp h1; simp; omega
      · have h2' := (hge_warn a).mp h2; simp; omega
      · have h2' : a.val < 60000 := by
          have := mt (hge_warn a).mpr h2; omega
        simp [h2']
  refine ⟨hstarved age, hwarn age, hclear age, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro hd
    obtain ⟨qh, hqh⟩ := classify_queue_health_total p.oldest_pending_age_ms
    obtain ⟨pa, hpa⟩ := decide_pty_action_total p
    simp [interactive.decide_interactive, hqh, hpa] at hd
    subst hd
    refine ⟨?_, ?_, ?_⟩
    · rw [← hstarved p.oldest_pending_age_ms, hqh]; simp
    · rw [← hwarn p.oldest_pending_age_ms, hqh]; simp
    · rw [← hclear p.oldest_pending_age_ms, hqh]; simp
  · simp [interactive.classify_queue_health]
  · simp [interactive.classify_queue_health, interactive.STARVATION_CRITICAL_MS,
      interactive.STARVATION_WARN_MS]
  · simp [interactive.classify_queue_health, interactive.STARVATION_CRITICAL_MS,
      interactive.STARVATION_WARN_MS]
  · simp [interactive.classify_queue_health, interactive.STARVATION_CRITICAL_MS,
      interactive.STARVATION_WARN_MS]
  · simp [interactive.classify_queue_health, interactive.STARVATION_CRITICAL_MS]
  · refine ⟨{
      guard := {
        fence := types.Fence.Open, pre_freeze_fence := types.Fence.Open,
        input_state := types.InputState.Idle, access_mode := types.AccessMode.Local,
        frozen := false, stop_requested := false, security_stopped := false
      },
      oldest_pending_age_ms := some 180000#u64, wait_subscribers := 0#u32,
      auto_delivery := true, attach_input_cooling_down := false,
      host_available := true, claim_available := true, eligible_batch_due := true,
      child_authority := interactive.ChildAuthority.AbsentOrExpired,
      prompt := interactive.PromptEvidence.CurrentReady
    }, { action := interactive.PtyAction.DeliverNow, health := interactive.QueueHealth.Starved },
    ?_, rfl, rfl⟩
    simp [interactive.decide_interactive, interactive.classify_queue_health,
      interactive.STARVATION_CRITICAL_MS, interactive.decide_pty_action,
      interactive.pty_preconditions_met, fence.admit_delivery,
      fence.check_not_security_stopped, fence.is_security_latched,
      fence.check_not_stop_requested, fence.check_not_frozen, fence.check_fence_open,
      fence.check_input_idle, try_branch_ok]

/-- Astra Group 4: `step_starvation_episode` is total, deduplicates repeated starved ticks
    under the exact same `episode_id` (while retrying `PersistAndEscalate` when active with
    `escalated = false`), clears on recovery to EITHER `Clear` OR `Warning` while retaining
    the prior `episode_id`, allocates a strictly new `episode_id` on a later independent
    starvation episode, and saturates safely at `MAX_U64` without overflow.

    Pure timing clause assumptions: durable finding persistence and actual shell commit within
    `W` are verified by the companion host conformance test
    (`queue_starvation_persists_dedups_and_surfaces_in_doctor` in `lean/proof-manifest.json`).
    Under those shell assumptions (preserved age `age_u64.val ≥ t_obs - t`, observation at
    `t_obs ∈ [t + 180000, t + 180000 + Δ]`, and durable commit at `t_commit ∈ [t_obs, t_obs + W]`),
    the pure classifier yields `Starved`, `t_commit` lies in `[t + 180000, t + 180000 + Δ + W]`,
    and `step_starvation_episode` emits `PersistAndEscalate` once and deduplicates repeat
    `Starved` ticks under the same `episode_id`. -/
theorem starvation_episode_dedup_and_bounded_visibility
    (s : interactive.StarvationEpisodeState) (h : interactive.QueueHealth)
    (t Δ W t_obs t_commit : Nat) (age_u64 : Std.U64) :
    (∃ o, interactive.step_starvation_episode s h = ok o) ∧
    (s.active = true → s.escalated = true →
      interactive.step_starvation_episode s interactive.QueueHealth.Starved =
        ok { state := s, action := interactive.StarvationStepAction.PersistFinding }) ∧
    (s.active = true → s.escalated = false →
      interactive.step_starvation_episode s interactive.QueueHealth.Starved =
        ok { state := { s with escalated := true },
             action := interactive.StarvationStepAction.PersistAndEscalate }) ∧
    (s.active = false → s.episode_id.val < types.MAX_U64.val →
      ∀ h_rec : interactive.QueueHealth,
        (h_rec = interactive.QueueHealth.Clear ∨ h_rec = interactive.QueueHealth.Warning) →
        ∃ o1 o2 o3,
          interactive.step_starvation_episode s interactive.QueueHealth.Starved = ok o1 ∧
          o1.action = interactive.StarvationStepAction.PersistAndEscalate ∧
          o1.state.active = true ∧
          o1.state.episode_id.val = s.episode_id.val + 1 ∧
          interactive.step_starvation_episode o1.state h_rec = ok o2 ∧
          o2.action = interactive.StarvationStepAction.ClearFinding ∧
          o2.state.active = false ∧
          o2.state.escalated = false ∧
          o2.state.episode_id = o1.state.episode_id ∧
          (o1.state.episode_id.val < types.MAX_U64.val →
            interactive.step_starvation_episode o2.state interactive.QueueHealth.Starved = ok o3 ∧
            o3.action = interactive.StarvationStepAction.PersistAndEscalate ∧
            o3.state.episode_id.val = o1.state.episode_id.val + 1 ∧
            o3.state.episode_id ≠ o1.state.episode_id)) ∧
    -- Pure timing & pure FSM step consequence under explicit shell observation/commit bounds
    -- (durable persistence & commit-deadline compliance enforced by companion host test).
    (t + 180000 ≤ t_obs → t_obs ≤ t + 180000 + Δ → t_obs ≤ t_commit → t_commit ≤ t_obs + W →
      t_obs - t ≤ age_u64.val →
      interactive.classify_queue_health (some age_u64) = ok interactive.QueueHealth.Starved ∧
      t + 180000 ≤ t_commit ∧
      t_commit ≤ t + 180000 + Δ + W ∧
      ∃ o_start o_repeat,
        interactive.step_starvation_episode
          { active := false, episode_id := s.episode_id, escalated := false }
          interactive.QueueHealth.Starved = ok o_start ∧
        o_start.action = interactive.StarvationStepAction.PersistAndEscalate ∧
        o_start.state.active = true ∧
        o_start.state.escalated = true ∧
        interactive.step_starvation_episode o_start.state interactive.QueueHealth.Starved = ok o_repeat ∧
        o_repeat.action = interactive.StarvationStepAction.PersistFinding ∧
        o_repeat.state.active = true ∧
        o_repeat.state.episode_id = o_start.state.episode_id) ∧
    interactive.step_starvation_episode
      { active := false, episode_id := types.MAX_U64, escalated := false }
      interactive.QueueHealth.Starved =
      ok { state := { active := true, episode_id := types.MAX_U64, escalated := true },
           action := interactive.StarvationStepAction.PersistAndEscalate } := by
  have hstep_start : ∀ id : Std.U64,
      ∃ o, interactive.step_starvation_episode
        { active := false, episode_id := id, escalated := false }
        interactive.QueueHealth.Starved = ok o ∧
        o.action = interactive.StarvationStepAction.PersistAndEscalate ∧
        o.state.active = true ∧ o.state.escalated = true ∧
        (id.val < types.MAX_U64.val → o.state.episode_id.val = id.val + 1) := by
    intro id
    by_cases hmax : id = types.MAX_U64
    · refine ⟨{
        state := { active := true, episode_id := types.MAX_U64, escalated := true },
        action := interactive.StarvationStepAction.PersistAndEscalate
      }, by simp [interactive.step_starvation_episode, hmax], rfl, rfl, rfl, ?_⟩
      intro hlt; subst hmax; omega
    · have hne : id.val ≠ 18446744073709551615 := by
        intro hv; apply hmax; apply UScalar.eq_of_val_eq; rw [max_u64_val]; exact hv
      have hlt := id.hBounds
      have hb : id.val + (1#u64).val < 2 ^ UScalarTy.U64.numBits := by
        simp [UScalarTy.numBits] at hlt ⊢; omega
      obtain ⟨nxt, hnxt, hnv⟩ := uadd_exists id 1#u64 hb
      refine ⟨{
        state := { active := true, episode_id := nxt, escalated := true },
        action := interactive.StarvationStepAction.PersistAndEscalate
      }, by simp [interactive.step_starvation_episode, hmax, hnxt], rfl, rfl, rfl, ?_⟩
      intro _; rw [hnv]; rfl
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · cases h with
    | Clear =>
      cases ha : s.active <;> exact ⟨_, by simp [interactive.step_starvation_episode, ha]; rfl⟩
    | Warning =>
      cases ha : s.active <;> exact ⟨_, by simp [interactive.step_starvation_episode, ha]; rfl⟩
    | Starved =>
      cases ha : s.active
      · obtain ⟨o, ho, _, _, _, _⟩ := hstep_start s.episode_id
        exact ⟨o, by
          simp [interactive.step_starvation_episode] at ho ⊢
          simpa [ha] using ho⟩
      · cases he : s.escalated <;> exact ⟨_, by simp [interactive.step_starvation_episode, ha, he]; rfl⟩
  · intro ha he
    simp [interactive.step_starvation_episode, ha, he]
  · intro ha he
    simp [interactive.step_starvation_episode, ha, he]
  · intro ha hlt h_rec hh_rec
    obtain ⟨o1, ho1, hact1, ha1, he1, hv1⟩ := hstep_start s.episode_id
    have ho1' : interactive.step_starvation_episode s interactive.QueueHealth.Starved = ok o1 := by
      simp [interactive.step_starvation_episode] at ho1 ⊢
      simpa [ha] using ho1
    have h1val : o1.state.episode_id.val = s.episode_id.val + 1 := hv1 hlt
    let o2 : interactive.StarvationStepOutcome := {
      state := { o1.state with active := false, escalated := false },
      action := interactive.StarvationStepAction.ClearFinding
    }
    have ho2 : interactive.step_starvation_episode o1.state h_rec = ok o2 := by
      rcases hh_rec with rfl | rfl <;> simp [interactive.step_starvation_episode, ha1, o2]
    obtain ⟨o3, ho3, hact3, _, _, hv3⟩ := hstep_start o1.state.episode_id
    refine ⟨o1, o2, o3, ho1', hact1, ha1, h1val, ho2, rfl, rfl, rfl, rfl, ?_⟩
    intro hlt1
    have ho3' : interactive.step_starvation_episode o2.state interactive.QueueHealth.Starved = ok o3 := by
      simpa [o2] using ho3
    have h3val : o3.state.episode_id.val = o1.state.episode_id.val + 1 := hv3 hlt1
    have hne : o3.state.episode_id ≠ o1.state.episode_id := by
      intro heq
      have := congrArg UScalar.val heq
      omega
    exact ⟨ho3', hact3, h3val, hne⟩
  · intro hge hle hge_com hcom hage
    have hage_ge : 180000 ≤ age_u64.val := by omega
    have hcls : interactive.classify_queue_health (some age_u64) = ok interactive.QueueHealth.Starved := by
      have hiff := (queue_health_exact_thresholds_and_starvation_orthogonality
        ({ guard := { fence := types.Fence.Open, pre_freeze_fence := types.Fence.Open,
                      input_state := types.InputState.Idle, access_mode := types.AccessMode.Local,
                      frozen := false, stop_requested := false, security_stopped := false },
           oldest_pending_age_ms := none, wait_subscribers := 0#u32,
           auto_delivery := false, attach_input_cooling_down := false,
           host_available := false, claim_available := false, eligible_batch_due := false,
           child_authority := interactive.ChildAuthority.AbsentOrExpired,
           prompt := interactive.PromptEvidence.Unavailable })
        ({ action := interactive.PtyAction.Hold, health := interactive.QueueHealth.Clear })
        (some age_u64)).1
      exact hiff.mpr ⟨age_u64, rfl, hage_ge⟩
    obtain ⟨o_start, ho_start, hact_s, ha_s, he_s, _⟩ := hstep_start s.episode_id
    let o_rep : interactive.StarvationStepOutcome :=
      { state := o_start.state, action := interactive.StarvationStepAction.PersistFinding }
    have ho_rep : interactive.step_starvation_episode o_start.state interactive.QueueHealth.Starved = ok o_rep := by
      simp [interactive.step_starvation_episode, ha_s, he_s, o_rep]
    exact ⟨hcls, by omega, by omega, o_start, o_rep, ho_start, hact_s, ha_s, he_s, ho_rep, rfl, ha_s, rfl⟩
  · simp [interactive.step_starvation_episode]

/-! ## Complete shell-called core helper theorems (zero unproven prod callers) -/

/-- Exact `iff` specifications and witnesses for every prod-called fence guard predicate and
    transition (`check_not_security_stopped`, `check_not_stop_requested`, `check_not_frozen`,
    `check_fence_open`, `hold_fence`, `release_fence`, `mark_fence_unknown`, `request_stop`). -/
theorem fence_guard_predicates_and_transitions_soundness (s : fence.SessionGuardState)
    (f : types.Fence) :
    (fence.check_not_security_stopped s = ok (core.result.Result.Ok ()) ↔
      s.security_stopped = false ∧ s.input_state ≠ types.InputState.SecurityStop) ∧
    (fence.check_not_stop_requested s = ok (core.result.Result.Ok ()) ↔
      s.stop_requested = false) ∧
    (fence.check_not_frozen s = ok (core.result.Result.Ok ()) ↔
      s.frozen = false) ∧
    (fence.check_fence_open f = ok (core.result.Result.Ok ()) ↔
      f = types.Fence.Open) ∧
    fence.check_fence_open types.Fence.Held = ok (core.result.Result.Err types.CoreError.FenceHeld) ∧
    fence.check_fence_open types.Fence.Unknown =
      ok (core.result.Result.Err types.CoreError.ReconciliationRequired) ∧
    (∀ s', fence.hold_fence s = ok (core.result.Result.Ok s') ↔
      s.fence ≠ types.Fence.Unknown ∧
      (s.frozen = false ∨ s.pre_freeze_fence ≠ types.Fence.Unknown) ∧
      s' = { s with
        fence := types.Fence.Held,
        pre_freeze_fence := if s.frozen then types.Fence.Held else s.pre_freeze_fence }) ∧
    ((s.fence = types.Fence.Unknown ∨ (s.frozen = true ∧ s.pre_freeze_fence = types.Fence.Unknown)) →
      fence.hold_fence s = ok (core.result.Result.Err types.CoreError.ReconciliationRequired)) ∧
    (∀ s', fence.release_fence s = ok (core.result.Result.Ok s') ↔
      s.security_stopped = false ∧ s.input_state ≠ types.InputState.SecurityStop ∧
      s.frozen = false ∧ s.fence ≠ types.Fence.Unknown ∧
      s' = { s with fence := types.Fence.Open }) ∧
    (∃ s', fence.mark_fence_unknown s = ok s' ∧ s'.fence = types.Fence.Unknown ∧
      (s.frozen = true → s'.pre_freeze_fence = types.Fence.Unknown) ∧
      (s.frozen = false → s'.pre_freeze_fence = s.pre_freeze_fence)) ∧
    fence.request_stop s = ok { s with stop_requested := true } := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · cases hs : s.security_stopped <;> cases hi : s.input_state <;>
      simp [fence.check_not_security_stopped, fence.is_security_latched, hs, hi]
  · cases hst : s.stop_requested <;> simp [fence.check_not_stop_requested, hst]
  · cases hf : s.frozen <;> simp [fence.check_not_frozen, hf]
  · cases f <;> simp [fence.check_fence_open]
  · simp [fence.check_fence_open]
  · simp [fence.check_fence_open]
  · intro s'
    rcases s with ⟨f0, pf0, i0, a0, fr0, st0, se0⟩
    cases f0 <;> cases fr0 <;> cases pf0 <;>
      simp [fence.hold_fence, fence.check_fence_known, fence.check_saved_fence_known,
        fence.with_fence, try_branch_ok, try_branch_err, from_residual_err]
    all_goals exact eq_comm
  · intro hbad
    rcases s with ⟨f0, pf0, i0, a0, fr0, st0, se0⟩
    cases f0 <;> cases fr0 <;> cases pf0 <;>
      simp [fence.hold_fence, fence.check_fence_known, fence.check_saved_fence_known,
        fence.with_fence, try_branch_ok, try_branch_err, from_residual_err] at hbad ⊢
  · intro s'
    cases hs : s.security_stopped <;> cases hi : s.input_state <;> cases hf : s.frozen <;>
      cases hfn : s.fence <;>
      simp [fence.release_fence, fence.check_not_security_stopped, fence.is_security_latched,
        fence.check_not_frozen, fence.with_fence, hs, hi, hf, hfn,
        try_branch_ok, try_branch_err, from_residual_err, eq_comm]
  · cases hf : s.frozen
    · exact ⟨{ s with fence := types.Fence.Unknown },
        by simp [fence.mark_fence_unknown, fence.with_fence, hf],
        rfl, (fun h => by cases h), (fun _ => rfl)⟩
    · exact ⟨{ s with fence := types.Fence.Unknown, pre_freeze_fence := types.Fence.Unknown },
        by simp [fence.mark_fence_unknown, fence.with_fence, hf],
        rfl, (fun _ => rfl), (fun h => by cases h)⟩
  · simp [fence.request_stop]

/-- Strict total order of `types.access_rank`: `Locked (1) < Local (2) < Remote (3)`. -/
theorem access_rank_total_order_soundness :
    types.access_rank types.AccessMode.Locked = ok 1#u8 ∧
    types.access_rank types.AccessMode.Local = ok 2#u8 ∧
    types.access_rank types.AccessMode.Remote = ok 3#u8 := by
  simp [types.access_rank]

/-- Exact `iff` specification and witnesses for `goal.check_goal_active`. -/
theorem goal_active_guard_soundness (st : types.GoalState) :
    (goal.check_goal_active st = ok (core.result.Result.Ok ()) ↔ st = types.GoalState.Active) ∧
    (st ≠ types.GoalState.Active →
      goal.check_goal_active st = ok (core.result.Result.Err types.CoreError.GoalNotActive)) ∧
    goal.check_goal_active types.GoalState.Active = ok (core.result.Result.Ok ()) ∧
    goal.check_goal_active types.GoalState.Inactive =
      ok (core.result.Result.Err types.CoreError.GoalNotActive) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · cases st <;> simp [goal.check_goal_active]
  · intro hne; cases st <;> simp [goal.check_goal_active] at hne ⊢
  · simp [goal.check_goal_active]
  · simp [goal.check_goal_active]

/-- Exact `iff` specification for `mailbox.mark_applied` plus existential admission progress
    witness for `mailbox.enqueue_record` (non-vacuous: valid states with capacity or an
    evictable `Applied` record always accept and assign `sequence + 1`). -/
theorem mailbox_mark_applied_and_enqueue_progress (s : mailbox.MailboxState) :
    ((s.applied_count.val < s.record_count.val ∧ s.record_count.val ≤ s.max_records.val) →
      ∃ s', mailbox.mark_applied s = ok (core.result.Result.Ok s') ∧
        s'.sequence = s.sequence ∧
        s'.record_count = s.record_count ∧
        s'.applied_count.val = s.applied_count.val + 1) ∧
    ((s.record_count.val < s.applied_count.val ∨ s.max_records.val < s.record_count.val ∨
      s.applied_count = s.record_count) →
      mailbox.mark_applied s = ok (core.result.Result.Err types.CoreError.InvalidCompaction)) ∧
    (s.sequence.val < types.MAX_U64.val →
      s.applied_count.val ≤ s.record_count.val →
      s.record_count.val ≤ s.max_records.val →
      (s.record_count.val < s.max_records.val ∨
        (s.notification_active = false ∧ 0 < s.applied_count.val)) →
      ∃ o, mailbox.enqueue_record s = ok (core.result.Result.Ok o) ∧
        o.assigned_sequence.val = s.sequence.val + 1) := by
  refine ⟨?_, ?_, ?_⟩
  · intro ⟨h1, h2⟩
    have hng1 : ¬ (s.applied_count > s.record_count) := by simp; omega
    have hng2 : ¬ (s.record_count > s.max_records) := by simp; omega
    have hne : s.applied_count ≠ s.record_count := by
      intro heq; have := congrArg UScalar.val heq; omega
    have hlt := s.record_count.hBounds
    have hb : s.applied_count.val + (1#u32).val < 2 ^ UScalarTy.U32.numBits := by
      simp [UScalarTy.numBits] at hlt ⊢; omega
    obtain ⟨na, hna, hnav⟩ := uadd_exists s.applied_count 1#u32 hb
    refine ⟨{ s with applied_count := na }, ?_, rfl, rfl, ?_⟩
    · simp [mailbox.mark_applied, mailbox.check_mailbox_consistent, hng1, hng2, hne, hna,
        try_branch_ok]
    · rw [hnav]; rfl
  · intro hbad
    unfold mailbox.mark_applied mailbox.check_mailbox_consistent
    rcases hbad with h1 | h2 | h3
    · have hg : s.applied_count > s.record_count := by simp; omega
      simp [hg, try_branch_err, from_residual_err]
    · by_cases hg1 : s.applied_count > s.record_count
      · simp [hg1, try_branch_err, from_residual_err]
      · have hg2 : s.record_count > s.max_records := by simp; omega
        simp [hg1, hg2, try_branch_err, from_residual_err]
    · by_cases hg1 : s.applied_count > s.record_count
      · simp [hg1, try_branch_err, from_residual_err]
      · by_cases hg2 : s.record_count > s.max_records
        · simp [hg1, hg2, try_branch_err, from_residual_err]
        · simp [hg2, h3, try_branch_ok]
  · intro hseq h1 h2 hroom
    have hseq_ne : s.sequence ≠ types.MAX_U64 := by
      intro heq; have := congrArg UScalar.val heq; omega
    have hng1 : ¬ (s.applied_count > s.record_count) := by simp; omega
    have hng2 : ¬ (s.record_count > s.max_records) := by simp; omega
    have hseq_hb : s.sequence.val + (1#u64).val < 2 ^ UScalarTy.U64.numBits := by
      have hm := max_u64_val
      simp [UScalarTy.numBits]; omega
    obtain ⟨ns, hns, hnsv⟩ := uadd_exists s.sequence 1#u64 hseq_hb
    rcases hroom with hlt_max | ⟨hnotif, happ_pos⟩
    · have hlt_u : s.record_count < s.max_records := by simp; omega
      have hrc_lt := s.max_records.hBounds
      have hrc_hb : s.record_count.val + (1#u32).val < 2 ^ UScalarTy.U32.numBits := by
        simp [UScalarTy.numBits] at hrc_lt ⊢; omega
      obtain ⟨nrc, hnrc, _⟩ := uadd_exists s.record_count 1#u32 hrc_hb
      refine ⟨{
        state := { s with sequence := ns, record_count := nrc },
        assigned_sequence := ns, evicted_applied := 0#u32
      }, ?_, by rw [hnsv]; rfl⟩
      simp [mailbox.enqueue_record, mailbox.check_sequence_available, hseq_ne,
        mailbox.check_mailbox_consistent, hng1, hng2, mailbox.make_room, hlt_u,
        hns, hnrc, try_branch_ok]
    · by_cases hlt_u : s.record_count < s.max_records
      · have hrc_lt := s.max_records.hBounds
        have hlt_v : s.record_count.val < s.max_records.val := by simpa using hlt_u
        have hrc_hb : s.record_count.val + (1#u32).val < 2 ^ UScalarTy.U32.numBits := by
          simp [UScalarTy.numBits] at hrc_lt ⊢; omega
        obtain ⟨nrc, hnrc, _⟩ := uadd_exists s.record_count 1#u32 hrc_hb
        refine ⟨{
          state := { s with sequence := ns, record_count := nrc },
          assigned_sequence := ns, evicted_applied := 0#u32
        }, ?_, by rw [hnsv]; rfl⟩
        simp [mailbox.enqueue_record, mailbox.check_sequence_available, hseq_ne,
          mailbox.check_mailbox_consistent, hng1, hng2, mailbox.make_room, hlt_u,
          hns, hnrc, try_branch_ok]
      · have happ_ne : s.applied_count ≠ 0#u32 := by
          intro heq; have := congrArg UScalar.val heq; have := u32_zero_val; omega
        have hsub_rc_hb : (1#u32).val ≤ s.record_count.val := by have := u32_one_val; omega
        have hsub_ap_hb : (1#u32).val ≤ s.applied_count.val := by have := u32_one_val; omega
        obtain ⟨rc1, hrc1, hrc1v⟩ := usub_exists s.record_count 1#u32 hsub_rc_hb
        obtain ⟨ap1, hap1, _⟩ := usub_exists s.applied_count 1#u32 hsub_ap_hb
        have hrc_b := s.record_count.hBounds
        have hrc2_hb : rc1.val + (1#u32).val < 2 ^ UScalarTy.U32.numBits := by
          simp [UScalarTy.numBits] at hrc_b ⊢; have := u32_one_val; omega
        obtain ⟨rc2, hrc2, _⟩ := uadd_exists rc1 1#u32 hrc2_hb
        refine ⟨{
          state := { s with sequence := ns, record_count := rc2, applied_count := ap1 },
          assigned_sequence := ns, evicted_applied := 1#u32
        }, ?_, by rw [hnsv]; rfl⟩
        simp [mailbox.enqueue_record, mailbox.check_sequence_available, hseq_ne,
          mailbox.check_mailbox_consistent, hng1, hng2, mailbox.make_room, hlt_u,
          mailbox.compact_one_applied, mailbox.check_compactable, hnotif, happ_ne,
          hrc1, hap1, hns, hrc2, try_branch_ok]

/-- Exact specifications, full-domain arming completeness (event-only, `after_secs`, and
    `every_secs`-only), and general overflow/invalid-schedule refusals for
    `reminders.is_timed_reminder`, `reminders.validate_reminder_schedule`, and
    `reminders.arm_reminder`. -/
theorem reminder_schedule_validation_and_arm_soundness (r : reminders.ReminderState)
    (now : Std.U64) :
    (reminders.is_timed_reminder r = ok true ↔ 0 < r.every_secs.val ∨ 0 < r.after_secs.val) ∧
    (reminders.validate_reminder_schedule r = ok (core.result.Result.Ok ()) ↔
      r.every_secs.val ≤ types.MAX_REMINDER_SECS.val ∧
      r.after_secs.val ≤ types.MAX_REMINDER_SECS.val ∧
      ((0 < r.every_secs.val ∨ 0 < r.after_secs.val) ↔ r.trigger_event_bit = 0#u32) ∧
      (r.trigger_event_bit &&& types.WAKE_UNDEFINED_BITS) = 0#u32) ∧
    (reminders.validate_reminder_schedule r =
        ok (core.result.Result.Err types.CoreError.InvalidReminderSchedule) →
      reminders.arm_reminder r now =
        ok (core.result.Result.Err types.CoreError.InvalidReminderSchedule)) ∧
    (reminders.validate_reminder_schedule r = ok (core.result.Result.Ok ()) →
      r.every_secs.val = 0 → r.after_secs.val = 0 →
      reminders.arm_reminder r now = ok (core.result.Result.Ok r)) ∧
    (reminders.validate_reminder_schedule r = ok (core.result.Result.Ok ()) →
      0 < r.after_secs.val →
      now.val + r.after_secs.val * 1000 ≤ types.MAX_U64.val →
      ∃ r', reminders.arm_reminder r now = ok (core.result.Result.Ok r') ∧
        r'.next_fire_ms.val = now.val + r.after_secs.val * 1000) ∧
    (reminders.validate_reminder_schedule r = ok (core.result.Result.Ok ()) →
      r.after_secs.val = 0 → 0 < r.every_secs.val →
      now.val + r.every_secs.val * 1000 ≤ types.MAX_U64.val →
      ∃ r', reminders.arm_reminder r now = ok (core.result.Result.Ok r') ∧
        r'.next_fire_ms.val = now.val + r.every_secs.val * 1000) ∧
    (reminders.validate_reminder_schedule r = ok (core.result.Result.Ok ()) →
      0 < r.after_secs.val →
      types.MAX_U64.val < now.val + r.after_secs.val * 1000 →
      reminders.arm_reminder r now =
        ok (core.result.Result.Err types.CoreError.TimestampOverflow)) ∧
    (reminders.validate_reminder_schedule r = ok (core.result.Result.Ok ()) →
      r.after_secs.val = 0 → 0 < r.every_secs.val →
      types.MAX_U64.val < now.val + r.every_secs.val * 1000 →
      reminders.arm_reminder r now =
        ok (core.result.Result.Err types.CoreError.TimestampOverflow)) ∧
    (∃ re, reminders.arm_reminder {
        enabled := true, once := false, every_secs := 0#u64, after_secs := 0#u64,
        trigger_event_bit := types.WAKE_GOAL_STEP, next_fire_ms := 0#u64, fired_count := 0#u32
      } 1000#u64 = ok (core.result.Result.Ok re)) ∧
    (∃ rt, reminders.arm_reminder {
        enabled := true, once := false, every_secs := 5#u64, after_secs := 0#u64,
        trigger_event_bit := 0#u32, next_fire_ms := 0#u64, fired_count := 0#u32
      } 1000#u64 = ok (core.result.Result.Ok rt) ∧ rt.next_fire_ms.val = 6000) := by
  have hgt0 : ∀ x : Std.U64, (x > 0#u64) ↔ 0 < x.val := by intro x; simp
  have htimed_iff : reminders.is_timed_reminder r = ok true ↔
      0 < r.every_secs.val ∨ 0 < r.after_secs.val := by
    unfold reminders.is_timed_reminder
    by_cases h1 : r.every_secs > 0#u64
    · simp [h1, (hgt0 _).mp h1]
    · by_cases h2 : r.after_secs > 0#u64
      · simp [h1, h2, (hgt0 _).mp h2]
      · simp [h1, h2]
        have h1' : r.every_secs.val = 0 := by have := mt (hgt0 _).mpr h1; omega
        have h2' : r.after_secs.val = 0 := by have := mt (hgt0 _).mpr h2; omega
        omega
  refine ⟨htimed_iff, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · unfold reminders.validate_reminder_schedule reminders.check_secs_in_range
      reminders.check_trigger_kind reminders.is_timed_reminder reminders.is_event_reminder
    by_cases he : r.every_secs > types.MAX_REMINDER_SECS
    · have hev : types.MAX_REMINDER_SECS.val < r.every_secs.val := by simpa using he
      simp [he, try_branch_err, from_residual_err]; omega
    · by_cases ha : r.after_secs > types.MAX_REMINDER_SECS
      · have hav : types.MAX_REMINDER_SECS.val < r.after_secs.val := by simpa using ha
        simp [he, ha, try_branch_ok, try_branch_err, from_residual_err]; omega
      · have hev : r.every_secs.val ≤ types.MAX_REMINDER_SECS.val := by
          have := mt (show types.MAX_REMINDER_SECS.val < r.every_secs.val → r.every_secs > types.MAX_REMINDER_SECS by
            intro h; simpa using h) he; omega
        have hav : r.after_secs.val ≤ types.MAX_REMINDER_SECS.val := by
          have := mt (show types.MAX_REMINDER_SECS.val < r.after_secs.val → r.after_secs > types.MAX_REMINDER_SECS by
            intro h; simpa using h) ha; omega
        simp only [he, ha, ↓reduceIte, try_branch_ok, bind_ok]
        by_cases h1 : r.every_secs > 0#u64 <;> by_cases h2 : r.after_secs > 0#u64 <;>
          by_cases h3 : r.trigger_event_bit = 0#u32
        · have h1v := (hgt0 _).mp h1
          simp [h1, h3, hev, hav, lift]; exact Or.inl h1v
        · have h1v := (hgt0 _).mp h1
          simp [h1, h3, hev, hav]; intro hz; omega
        · have h1v := (hgt0 _).mp h1
          simp [h1, h3, hev, hav, lift]; exact Or.inl h1v
        · have h1v := (hgt0 _).mp h1
          simp [h1, h3, hev, hav]; intro hz; omega
        · have h2v := (hgt0 _).mp h2
          simp [h1, h2, h3, hev, hav, lift]; exact Or.inr h2v
        · have h2v := (hgt0 _).mp h2
          simp [h1, h2, h3, hev, hav]; intro _ hz; omega
        · have h1v : r.every_secs.val = 0 := by have := mt (hgt0 _).mpr h1; omega
          have h2v : r.after_secs.val = 0 := by have := mt (hgt0 _).mpr h2; omega
          simp [h1, h2, h3, h1v, h2v]
        · have h1v : r.every_secs.val = 0 := by have := mt (hgt0 _).mpr h1; omega
          have h2v : r.after_secs.val = 0 := by have := mt (hgt0 _).mpr h2; omega
          simp [h1, h2, h3, h1v, h2v, lift]
          constructor
          · intro hz
            apply UScalar.eq_of_val_eq
            simpa [UScalar.val_and] using hz
          · intro hz
            have := congrArg UScalar.val hz
            simpa [UScalar.val_and] using this
  · intro hinv
    simp [reminders.arm_reminder, hinv, try_branch_err, from_residual_err]
  · intro hval he ha
    have hnt : reminders.is_timed_reminder r = ok false := by
      unfold reminders.is_timed_reminder
      have h1 : ¬ (r.every_secs > 0#u64) := by rw [hgt0]; omega
      have h2 : ¬ (r.after_secs > 0#u64) := by rw [hgt0]; omega
      simp [h1, h2]
    simp [reminders.arm_reminder, hval, hnt, try_branch_ok]
  · intro hval ha_pos hno_ov
    have hgt_a : r.after_secs > 0#u64 := (hgt0 _).mpr ha_pos
    have ht : reminders.is_timed_reminder r = ok true := htimed_iff.mpr (Or.inr ha_pos)
    obtain ⟨nxt, hcomp, hnv⟩ := compute_next_fire_exists hno_ov
    refine ⟨{ r with next_fire_ms := nxt }, ?_, hnv⟩
    simp [reminders.arm_reminder, hval, ht, hgt_a, hcomp, try_branch_ok]
  · intro hval ha_zero he_pos hno_ov
    have hng_a : ¬ (r.after_secs > 0#u64) := by rw [hgt0]; omega
    have ht : reminders.is_timed_reminder r = ok true := htimed_iff.mpr (Or.inl he_pos)
    obtain ⟨nxt, hcomp, hnv⟩ := compute_next_fire_exists hno_ov
    refine ⟨{ r with next_fire_ms := nxt }, ?_, hnv⟩
    simp [reminders.arm_reminder, hval, ht, hng_a, hcomp, try_branch_ok]
  · intro hval ha_pos hov
    have hgt_a : r.after_secs > 0#u64 := (hgt0 _).mpr ha_pos
    have ht : reminders.is_timed_reminder r = ok true := htimed_iff.mpr (Or.inr ha_pos)
    simp [reminders.arm_reminder, hval, ht, hgt_a, compute_next_fire_overflow hov,
      try_branch_ok, try_branch_err, from_residual_err]
  · intro hval ha_zero he_pos hov
    have hng_a : ¬ (r.after_secs > 0#u64) := by rw [hgt0]; omega
    have ht : reminders.is_timed_reminder r = ok true := htimed_iff.mpr (Or.inl he_pos)
    simp [reminders.arm_reminder, hval, ht, hng_a, compute_next_fire_overflow hov,
      try_branch_ok, try_branch_err, from_residual_err]
  · refine ⟨{
      enabled := true, once := false, every_secs := 0#u64, after_secs := 0#u64,
      trigger_event_bit := types.WAKE_GOAL_STEP, next_fire_ms := 0#u64, fired_count := 0#u32
    }, ?_⟩
    simp [reminders.arm_reminder, reminders.validate_reminder_schedule,
      reminders.check_secs_in_range, reminders.check_trigger_kind,
      reminders.is_timed_reminder, reminders.is_event_reminder,
      types.MAX_REMINDER_SECS, types.WAKE_GOAL_STEP, types.WAKE_UNDEFINED_BITS,
      lift, try_branch_ok]
  · have hms := ms_per_sec_val
    have hmax_64 := max_u64_val
    have h5 : (5#u64 : Std.U64).val = 5 := by decide
    have h1000 : (1000#u64 : Std.U64).val = 1000 := by decide
    have hmul_b : (5#u64 : Std.U64).val * types.MS_PER_SEC.val ≤ UScalar.max UScalarTy.U64 := by
      rw [h5, hms, UScalar.max]; simp [UScalarTy.numBits]
    obtain ⟨delta, hdelta, hdv⟩ := umul_exists (5#u64) types.MS_PER_SEC hmul_b
    rw [h5, hms] at hdv
    obtain ⟨rem, hrem, hremv⟩ := usub_exists types.MAX_U64 delta (by rw [hmax_64, hdv]; omega)
    rw [hmax_64] at hremv
    obtain ⟨nxt, hnxt, hnxtv⟩ := uadd_exists (1000#u64) delta
      (by simp [UScalarTy.numBits]; omega)
    have hng_add : ¬ (rem.val < 1000) := by omega
    refine ⟨{
      enabled := true, once := false, every_secs := 5#u64, after_secs := 0#u64,
      trigger_event_bit := 0#u32, next_fire_ms := nxt, fired_count := 0#u32
    }, ?_, ?_⟩
    · simp [reminders.arm_reminder, reminders.validate_reminder_schedule,
        reminders.check_secs_in_range, reminders.check_trigger_kind,
        reminders.is_timed_reminder, reminders.is_event_reminder,
        reminders.compute_next_fire_ms, reminders.check_secs_convertible,
        reminders.check_add_room, types.MAX_REMINDER_SECS, types.WAKE_UNDEFINED_BITS,
        hdelta, hrem, hng_add, hnxt, lift, try_branch_ok]
    · show nxt.val = 6000
      rw [hnxtv, h1000, hdv]

end SanctuaryCore.Proofs
