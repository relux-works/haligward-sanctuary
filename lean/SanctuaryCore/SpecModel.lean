import SanctuaryCore.SanctuaryCore

open Aeneas Aeneas.Std sanctuary_core

namespace SanctuaryCore

-- Share the data vocabulary with the extraction. Decisions below are pure.
deriving instance DecidableEq for types.InputState, types.Fence, types.AccessMode,
  types.GoalState, interactive.DeliveryPolicy, interactive.ChildAuthority,
  interactive.PromptEvidence, interactive.QueueHealth

abbrev Verdict (α : Type) := Except types.CoreError α

def retain {α : Type} (s : α) : Verdict α → α
  | .ok t => t
  | .error _ => s

namespace GuardSpec
abbrev State := fence.SessionGuardState
abbrev GuardCmd := fence.GuardCommand

def ValidGuard (s : State) : Prop :=
  (s.input_state = .SecurityStop → s.security_stopped = true) ∧
  (s.frozen = true ∧ s.fence = .Unknown → s.pre_freeze_fence = .Unknown)

abbrev latched (s : State) := s.security_stopped = true ∨ s.input_state = .SecurityStop

def rank : types.AccessMode → Nat
  | .Locked => 1
  | .Local => 2
  | .Remote => 3

def writeFence (s : State) (f : types.Fence) : State :=
  if s.frozen then { s with fence := f, pre_freeze_fence := f } else { s with fence := f }

def delivery (s : State) : Verdict Unit :=
  if latched s then .error .SecurityStopped
  else if s.stop_requested then .error .SessionStopped
  else if s.frozen then .error .SessionFrozen
  else if s.fence = .Unknown then .error .ReconciliationRequired
  else if s.fence = .Held then .error .FenceHeld
  else if s.input_state = .Idle then .ok () else .error .InputIneligible

def reconcile (s : State) (healthy : Bool) (n : Std.U32) (isFence : Bool) : Verdict State :=
  if latched s then .error .SecurityStopped
  else if s.stop_requested then .error .SessionStopped
  else if healthy = false ∨ n ≠ 0#u32 then .error .RunnerUnhealthy
  else if isFence then
    if s.frozen then .error .SessionFrozen
    else .ok (if s.fence = .Unknown then { s with fence := .Open } else s)
  else .ok (if s.input_state = .Unknown then { s with input_state := .Idle } else s)

def step (s : State) : GuardCmd → Verdict State
  | .HoldFence =>
    if s.fence = .Unknown ∨ (s.frozen = true ∧ s.pre_freeze_fence = .Unknown)
    then .error .ReconciliationRequired else .ok (writeFence s .Held)
  | .ReleaseFence =>
    if latched s then .error .SecurityStopped
    else if s.frozen then .error .SessionFrozen
    else if s.fence = .Unknown then .error .ReconciliationRequired
    else .ok { s with fence := .Open }
  | .MarkFenceUnknown => .ok (writeFence s .Unknown)
  | .TriggerSecurityStop => .ok { s with input_state := .SecurityStop, security_stopped := true }
  | .RequestStop => .ok { s with stop_requested := true }
  | .SetInputState i =>
    if latched s then .error .SecurityStopped
    else if s.input_state = .Unknown ∧ i = .Idle then .error .ReconciliationRequired
    else .ok { s with input_state := i, security_stopped := decide (i = .SecurityStop) }
  | .ReconcileInputState h n => reconcile s h n false
  | .ReconcileFence h n => reconcile s h n true
  | .SetAccessMode m cap =>
    if s.access_mode = .Locked ∧ m ≠ .Locked then .error .LockedAccessImmutable
    else if rank cap < rank m then .error .AccessExceedsGlobalCeiling
    else .ok { s with access_mode := m }
  | .Freeze =>
    if s.frozen then .error .AlreadyFrozen
    else .ok { s with frozen := true, pre_freeze_fence := s.fence }
  | .Unfreeze =>
    if s.frozen then .ok { s with frozen := false, fence := s.pre_freeze_fence }
    else .error .NotFrozen

/-- Clean fresh host boot state (independent of `ValidGuard`). -/
def Fresh (s : State) : Prop :=
  s.fence = .Open ∧ s.pre_freeze_fence = .Open ∧ s.input_state = .Idle ∧
  s.frozen = false ∧ s.stop_requested = false ∧ s.security_stopped = false

/-- Crash-recovery boot state (independent of `ValidGuard`): host restores with
an unknown fence pending reconciliation (whether unfrozen or frozen); if
persisted input was `SecurityStop`, the security latch is set. -/
def Restored (s : State) : Prop :=
  s.fence = .Unknown ∧ s.pre_freeze_fence = .Unknown ∧
  (s.input_state = .SecurityStop → s.security_stopped = true)

/-- Supported ordinary-stop resumption (`resume_stopped_state`): clears a
non-security stop latch on a known fence, reopening `pre_freeze_fence` when
frozen or active `fence` otherwise, and resets `input_state` to `Idle`. -/
def resumeStopped (s : State) : Option State :=
  if s.stop_requested = false ∨ latched s ∨ s.fence = .Unknown ∨
     (s.frozen = true ∧ s.pre_freeze_fence = .Unknown) then
    none
  else if s.frozen = true then
    some { s with stop_requested := false, pre_freeze_fence := .Open, input_state := .Idle }
  else
    some { s with stop_requested := false, fence := .Open, input_state := .Idle }

theorem fresh_valid {s : State} (h : Fresh s) : ValidGuard s := by
  obtain ⟨_, _, hi, hf, _, _⟩ := h
  exact ⟨(fun hsec => by rw [hi] at hsec; cases hsec), (fun hfr => by rw [hf] at hfr; cases hfr.1)⟩

theorem restored_valid {s : State} (h : Restored s) : ValidGuard s := by
  obtain ⟨_, hpf, hl⟩ := h
  exact ⟨hl, fun _ => hpf⟩

theorem resumed_valid {s t : State} (h : resumeStopped s = some t) :
    ¬ latched s ∧ ValidGuard t := by
  unfold resumeStopped at h
  split_ifs at h with hbad hfr
  · cases h
    have hl : ¬ latched s := fun x => hbad (Or.inr (Or.inl x))
    have hu : s.fence ≠ .Unknown := fun x => hbad (Or.inr (Or.inr (Or.inl x)))
    exact ⟨hl, by simp [ValidGuard, hu]⟩
  · cases h
    have hl : ¬ latched s := fun x => hbad (Or.inr (Or.inl x))
    exact ⟨hl, by simp [ValidGuard, hfr]⟩

inductive Reachable : State → Prop where
  | initial (s) : Fresh s → Reachable s
  | restored (s) : Restored s → Reachable s
  | resumedStopped {s t} : Reachable s → resumeStopped s = some t → Reachable t
  | accepted {s t c} : Reachable s → step s c = .ok t → Reachable t
  | refused {s t c e} : Reachable s → step s c = .error e → t = s → Reachable t

def Latches (s t : State) : Prop :=
  (s.security_stopped = true → t.security_stopped = true) ∧
  (s.input_state = .SecurityStop → t.input_state = .SecurityStop) ∧
  (s.stop_requested = true → t.stop_requested = true) ∧
  (s.access_mode = .Locked → t.access_mode = .Locked)

set_option maxHeartbeats 1000000 in
theorem transition {s t : State} {c : GuardCmd} (h : step s c = .ok t) :
    Latches s t ∧ (ValidGuard s → ValidGuard t) ∧
    (ValidGuard s → s.fence = .Unknown → t.fence ≠ .Unknown →
      c = .ReconcileFence true 0#u32) := by
  cases c <;> simp only [step, reconcile, writeFence, latched] at h <;>
    (try split_ifs at h) <;> cases h <;>
    simp [Latches, ValidGuard] <;> grind

theorem valid {s} (h : Reachable s) : ValidGuard s := by
  induction h with
  | initial _ hf => exact fresh_valid hf
  | restored _ hr => exact restored_valid hr
  | resumedStopped _ hr _ => exact (resumed_valid hr).2
  | accepted _ hs ih => exact (transition hs).2.1 ih
  | refused _ _ ht ih => exact ht.symm ▸ ih

-- Each list describes one epoch. A rejected command consumes a slot and leaves state intact.
def stepTrace : State → List GuardCmd → State
  | s, [] => s
  | s, c :: cs => stepTrace (retain s (step s c)) cs

theorem trace (s : State) (cs : List GuardCmd) :
    Latches s (stepTrace s cs) ∧ (Reachable s → Reachable (stepTrace s cs)) := by
  induction cs generalizing s with
  | nil => simp [stepTrace, Latches]
  | cons c cs ih =>
    rw [stepTrace]
    cases h : step s c with
    | error e => exact ⟨(ih s).1, fun r => (ih s).2 (.refused r h rfl)⟩
    | ok t =>
      refine ⟨?_, fun r => (ih t).2 (.accepted r h)⟩
      have a := (transition h).1
      have b := (ih t).1
      unfold Latches at a b ⊢
      exact ⟨b.1 ∘ a.1, b.2.1 ∘ a.2.1, b.2.2.1 ∘ a.2.2.1, b.2.2.2 ∘ a.2.2.2⟩

end GuardSpec

namespace InteractiveSpec
open interactive

def healBusy (s : GuardSpec.State) : Verdict GuardSpec.State :=
  if GuardSpec.latched s then .error .SecurityStopped
  else if s.input_state ≠ .Busy then .error .InputIneligible
  else if s.stop_requested then .error .SessionStopped
  else if s.frozen then .error .SessionFrozen
  else if s.fence = .Unknown then .error .ReconciliationRequired
  else if s.fence = .Held then .error .FenceHeld
  else .ok { s with input_state := .Idle }

abbrev Ready (p : InteractiveProbe) :=
  p.host_available = true ∧ p.claim_available = true ∧ p.eligible_batch_due = true ∧
  p.delivery_policy = .Auto ∧ p.wait_subscribers = 0#u32 ∧ p.attach_input_cooling_down = false

abbrev Eligible (p : InteractiveProbe) :=
  Ready p ∧ p.oldest_pending_age_ms.isSome = true ∧ p.guard.security_stopped = false ∧
  p.guard.stop_requested = false ∧ p.guard.frozen = false ∧ p.guard.fence = .Open

abbrev Direct (p : InteractiveProbe) :=
  Eligible p ∧ p.guard.input_state = .Idle ∧ p.child_authority ≠ .InhibitsInput ∧
  (p.prompt = .CurrentReady ∨ p.prompt = .StableReady)

abbrev Healing (p : InteractiveProbe) :=
  Eligible p ∧ p.guard.input_state = .Busy ∧ p.child_authority = .AbsentOrExpired ∧
  p.prompt = .StableReady

def decide (p : InteractiveProbe) : PtyAction :=
  if Direct p then .DeliverNow else if Healing p then .SelfHealIdleAndDeliver else .Hold

theorem partition (p : InteractiveProbe) :
    (decide p = .DeliverNow ↔ Direct p) ∧
    (decide p = .SelfHealIdleAndDeliver ↔ Healing p) ∧
    (decide p = .Hold ↔ ¬ Direct p ∧ ¬ Healing p) := by
  have disjoint : Direct p → ¬ Healing p := fun a b => by
    have := a.2.1.symm.trans b.2.1
    contradiction
  by_cases hd : Direct p
  · have nh : ¬ Healing p := disjoint hd
    have hd_eq : decide p = .DeliverNow := by unfold decide; split_ifs; rfl
    rw [hd_eq]
    refine ⟨Iff.intro (fun _ => hd) (fun _ => rfl),
      Iff.intro (fun h => by cases h) (fun hh => absurd hh nh),
      Iff.intro (fun h => by cases h) (fun h => absurd hd h.1)⟩
  · by_cases hh : Healing p
    · have hh_eq : decide p = .SelfHealIdleAndDeliver := by
        unfold decide
        simp only [eq_false hd, eq_true hh, ↓reduceIte]
      rw [hh_eq]
      refine ⟨Iff.intro (fun h => by cases h) (fun d => absurd d hd),
        Iff.intro (fun _ => hh) (fun _ => rfl),
        Iff.intro (fun h => by cases h) (fun h => absurd hh h.2)⟩
    · have ho_eq : decide p = .Hold := by
        unfold decide
        simp only [eq_false hd, eq_false hh, ↓reduceIte]
      rw [ho_eq]
      refine ⟨Iff.intro (fun h => by cases h) (fun d => absurd d hd),
        Iff.intro (fun h => by cases h) (fun h' => absurd h' hh),
        Iff.intro (fun _ => ⟨hd, hh⟩) (fun _ => rfl)⟩

def queueHealth : Option Std.U64 → QueueHealth
  | none => .Clear
  | some x => if 180000 ≤ x.val then .Starved else if 60000 ≤ x.val then .Warning else .Clear

def severity : QueueHealth → Nat
  | .Clear => 0
  | .Warning => 1
  | .Starved => 2

theorem monotone (x y : Std.U64) (h : x.val ≤ y.val) :
    severity (queueHealth (some x)) ≤ severity (queueHealth (some y)) := by
  simp only [queueHealth]
  split_ifs <;> simp [severity] <;> omega

def episodeId : StarvationEpisode → Std.U64
  | .Inactive n | .ActiveUnescalated n | .ActiveEscalated n => n

def nextId (x : Std.U64) : Std.U64 :=
  if h : x.val + 1 < 2 ^ UScalarTy.U64.numBits then UScalar.ofNatCore _ h else x

def stepStarvation (s : StarvationEpisode) (q : QueueHealth) :
    StarvationEpisode × StarvationStepAction :=
  match q, s with
  | .Starved, .Inactive n => (.ActiveEscalated (nextId n), .PersistAndEscalate)
  | .Starved, .ActiveUnescalated n => (.ActiveEscalated n, .PersistAndEscalate)
  | .Starved, .ActiveEscalated _ => (s, .PersistFinding)
  | _, .Inactive _ => (s, .None)
  | _, _ => (.Inactive (episodeId s), .ClearFinding)

def stepStarvationTrace : StarvationEpisode → List QueueHealth →
    StarvationEpisode × List StarvationStepAction
  | s, [] => (s, [])
  | s, q :: qs =>
    let out := stepStarvation s q
    let tail := stepStarvationTrace out.1 qs
    (tail.1, out.2 :: tail.2)

theorem idTrace (s : StarvationEpisode) (qs : List QueueHealth) :
    (episodeId s).val ≤ (episodeId (stepStarvationTrace s qs).1).val := by
  induction qs generalizing s with
  | nil => exact Nat.le_refl _
  | cons q qs ih =>
    refine Nat.le_trans ?_ (ih (stepStarvation s q).1)
    cases q <;> cases s <;> simp [stepStarvation, episodeId]
    unfold nextId
    split <;> simp

theorem saturated (s : StarvationEpisode) (qs : List QueueHealth)
    (h : episodeId s = types.MAX_U64) :
    episodeId (stepStarvationTrace s qs).1 = types.MAX_U64 := by
  have hm := idTrace s qs
  rw [h] at hm
  apply UScalar.eq_of_val_eq
  have hb := (episodeId (stepStarvationTrace s qs).1).hBounds
  have hx : types.MAX_U64.val = 18446744073709551615 := by unfold types.MAX_U64; decide
  simp only [UScalarTy.numBits] at hb
  omega

theorem recovery (s : StarvationEpisode) (q : QueueHealth) (hq : q ≠ .Starved)
    (h : (episodeId s).val < types.MAX_U64.val) :
    (episodeId (stepStarvationTrace s [q, .Starved]).1).val = (episodeId s).val + 1 := by
  have hb : (episodeId s).val + 1 < 2 ^ UScalarTy.U64.numBits := Nat.lt_of_le_of_lt h types.MAX_U64.hBounds
  have hn : (nextId (episodeId s)).val = (episodeId s).val + 1 := by
    simp only [nextId, hb, ↓reduceDIte, UScalar.ofNatCore_val_eq]
  cases q <;> cases s <;> first | contradiction | exact hn

-- Any contiguous run is a replicate, including a run beginning just after restoration.
theorem dedup (s : StarvationEpisode) (n : Nat) :
    (stepStarvationTrace s (List.replicate n .Starved)).2 =
      match n with
      | 0 => []
      | k + 1 => (stepStarvation s .Starved).2 :: List.replicate k .PersistFinding := by
  have tail (id : Std.U64) (k : Nat) :
      (stepStarvationTrace (.ActiveEscalated id) (List.replicate k .Starved)).2 =
        List.replicate k .PersistFinding := by
    induction k with
    | zero => rfl
    | succ k ih => simp [List.replicate_succ, stepStarvationTrace, stepStarvation, ih]
  cases n with
  | zero => rfl
  | succ k =>
    cases s <;> simp [List.replicate_succ, stepStarvationTrace, stepStarvation, tail]

end InteractiveSpec

namespace MailboxSpec

structure State where
  sequence : Nat
  records : Nat
  applied : Nat
  max_records : Nat
  notifying : Bool

abbrev ValidMailbox (s : State) := s.applied ≤ s.records ∧ s.records ≤ s.max_records
def trim (s : State) (k : Nat) : State :=
  { s with records := s.records - k, applied := s.applied - k }

def compactOne (s : State) : Verdict State :=
  if ¬ ValidMailbox s then .error .InvalidCompaction
  else if s.notifying = true ∨ s.applied = 0 then .error .QueueCapacityExceeded
  else .ok (trim s 1)

def compactBatch (s : State) (k : Nat) : Verdict State :=
  if ¬ ValidMailbox s then .error .InvalidCompaction
  else if k = 0 then .ok s
  else if s.notifying = true ∨ s.applied < k then .error .QueueCapacityExceeded
  else .ok (trim s k)

def iterate : Nat → (State → Verdict State) → State → Verdict State
  | 0, _, s => .ok s
  | n + 1, f, s => match f s with
    | .error e => .error e
    | .ok t => iterate n f t

theorem single (s : State) : compactBatch s 1 = compactOne s := by
  simp [compactBatch, compactOne]

theorem batch (s : State) (k : Nat) (h : ValidMailbox s) :
    compactBatch s k = iterate k compactOne s := by
  induction k generalizing s with
  | zero => simp [compactBatch, h, iterate]
  | succ k ih =>
    rw [iterate]
    by_cases blocked : s.notifying = true ∨ s.applied = 0
    · rcases blocked with hn | ha
      · simp [compactBatch, compactOne, h, hn]
      · simp [compactBatch, compactOne, h, ha]
    · have ht : ValidMailbox (trim s 1) := by
        unfold ValidMailbox at *
        simp only [trim]
        omega
      rw [show compactOne s = .ok (trim s 1) by simp [compactOne, h, blocked]]
      change compactBatch s (k + 1) = iterate k compactOne (trim s 1)
      rw [← ih _ ht]
      have pos : 0 < s.applied := Nat.pos_of_ne_zero (not_or.mp blocked).2
      have shift : (s.notifying = true ∨ s.applied < k + 1) ↔ (s.notifying = true ∨ s.applied - 1 < k) := by
        constructor <;> (intro h0; rcases h0 with h1 | h2; exact .inl h1; exact .inr (by omega))
      have twice : trim (trim s 1) k = trim s (k + 1) := by
        simp [trim, Nat.sub_sub, Nat.add_comm]
      have hk0 : ¬ (k + 1 = 0) := Nat.succ_ne_zero k
      unfold compactBatch
      rw [ite_eq_right (fun hn => absurd h hn), ite_eq_right (fun hz => absurd hz hk0),
        ite_eq_right (fun hn => absurd ht hn)]
      cases k with
      | zero =>
        have hb : ¬ (s.notifying = true ∨ s.applied < 1) := by
          intro h0
          rcases h0 with h1 | h2
          · exact blocked (.inl h1)
          · exact blocked (.inr (by omega))
        rw [ite_eq_right (fun h0 => absurd h0 hb)]
        simp
      | succ k =>
        have hk1 : ¬ (k + 1 = 0) := Nat.succ_ne_zero k
        rw [ite_eq_right (fun hz => absurd hz hk1), twice]
        change (if s.notifying = true ∨ s.applied < k + 1 + 1 then Except.error types.CoreError.QueueCapacityExceeded
          else Except.ok (trim s (k + 1 + 1))) =
          if s.notifying = true ∨ s.applied - 1 < k + 1 then Except.error types.CoreError.QueueCapacityExceeded
          else Except.ok (trim s (k + 1 + 1))
        by_cases hcond : s.notifying = true ∨ s.applied < k + 1 + 1
        · have hcond' : s.notifying = true ∨ s.applied - 1 < k + 1 := shift.mp hcond
          simp only [eq_true hcond, eq_true hcond', ↓reduceIte]
        · have hcond' : ¬ (s.notifying = true ∨ s.applied - 1 < k + 1) := fun x => hcond (shift.mpr x)
          simp only [eq_false hcond, eq_false hcond', ↓reduceIte]

theorem atomic (s : State) (k : Nat) (h : s.applied < k) :
    compactBatch s k = .error (if ValidMailbox s then .QueueCapacityExceeded else .InvalidCompaction) ∧
    retain s (compactBatch s k) = s := by
  have hk : k ≠ 0 := by omega
  by_cases v : ValidMailbox s <;> simp [compactBatch, v, hk, h, retain]

def appendRecord (s : State) : State :=
  { s with sequence := s.sequence + 1, records := s.records + 1 }

def enqueue (s : State) : Verdict (State × Nat) :=
  if s.sequence = types.MAX_U64.val then .error .SequenceExhausted
  else if ¬ ValidMailbox s then .error .InvalidCompaction
  else if s.records < s.max_records then .ok (appendRecord s, 0)
  else if s.notifying = true ∨ s.applied = 0 then .error .QueueCapacityExceeded
  else .ok (appendRecord (trim s 1), 1)

def mark (s : State) : Verdict State :=
  if ¬ ValidMailbox s ∨ s.applied = s.records then .error .InvalidCompaction
  else .ok { s with applied := s.applied + 1 }

def replaceQueued (s : State) (c : mailbox.CandidateState) : Verdict State :=
  if ¬ ValidMailbox s then .error .InvalidCompaction
  else if s.notifying = true then .error .QueueCapacityExceeded
  else match c with
    | .Queued =>
      if s.applied = s.records then .error .InvalidCompaction
      else .ok s
    | .Unknown | .Applied => .error .RecordNotQueued

inductive Op where
  | push | applyRecord | compact (k : Nat) | replaceQueued (c : mailbox.CandidateState)

def step (s : State) : Op → Verdict State
  | .push => match enqueue s with
    | .ok o => .ok o.1
    | .error e => .error e
  | .applyRecord => mark s
  | .compact k => compactBatch s k
  | .replaceQueued c => replaceQueued s c

def stepTrace : State → List Op → State
  | s, [] => s
  | s, c :: cs => stepTrace (retain s (step s c)) cs

theorem enqueued {s t : State} {n} (h : enqueue s = .ok (t, n)) :
    ValidMailbox t ∧ t.sequence = s.sequence + 1 ∧ n ≤ 1 ∧
    t.records + n = s.records + 1 ∧ t.applied + n = s.applied ∧
    t.notifying = s.notifying ∧ t.max_records = s.max_records := by
  unfold enqueue ValidMailbox at h
  split_ifs at h <;> simp [appendRecord, trim] at h <;>
    rcases h with ⟨rfl, rfl⟩ <;> simp [ValidMailbox] <;> omega

theorem trace (s : State) (ops : List Op) (h : ValidMailbox s) :
    ValidMailbox (stepTrace s ops) := by
  induction ops generalizing s with
  | nil => exact h
  | cons c cs ih =>
    rw [stepTrace]
    apply ih
    cases c with
    | push =>
      simp only [step]
      cases he : enqueue s with
      | error => exact h
      | ok o => exact (enqueued (t := o.1) (n := o.2) he).1
    | applyRecord =>
      simp [step, mark, h]
      split <;> simp [retain, ValidMailbox] <;> unfold ValidMailbox at h <;> omega
    | compact =>
      simp [step, compactBatch, h]
      split_ifs <;> simp [retain, ValidMailbox, trim] <;> unfold ValidMailbox at h <;> omega
    | replaceQueued cand =>
      have hret : retain s (step s (.replaceQueued cand)) = s := by
        cases cand <;> unfold step replaceQueued <;> split_ifs <;> rfl
      rw [hret]
      exact h

end MailboxSpec

namespace GoalSpec

structure Chain where
  state : types.GoalState
  current_index : Nat
  step_count : Nat
  nudges_sent : Nat
  max_nudges : Nat
  grace_ms : Nat

def ValidGoalChain (g : Chain) : Prop :=
  1 ≤ g.step_count ∧ 1 ≤ g.max_nudges ∧ 1 ≤ g.grace_ms ∧
  (g.state = .Active → g.current_index < g.step_count ∧ g.nudges_sent < g.max_nudges)

def rank (g : Chain) : Nat :=
  if g.state = .Active then
    (g.step_count - 1 - g.current_index) * g.max_nudges + (g.max_nudges - g.nudges_sent)
  else 0

def start (steps limit grace : Nat) : Verdict Chain :=
  if steps = 0 ∨ limit = 0 ∨ grace = 0 then .error .InvalidGoalSpec
  else .ok ⟨.Active, 0, steps, 0, limit, grace⟩

abbrev Quiet (p : goal.QuiescenceProbe) (grace : Nat) :=
  p.input_state = .Idle ∧ p.background_work = 0#u32 ∧ p.frozen = false ∧
    grace ≤ p.elapsed_idle_ms.val

inductive Op where
  | advance (predicate : Bool)
  | nudge (probe : goal.QuiescenceProbe)

def step (g : Chain) (c : Op) : Verdict (Chain × types.GoalAction) :=
  if g.state ≠ .Active then .error .GoalNotActive
  else match c with
  | .advance b =>
    if b = false then .error .GoalPredicateUnmet
    else if g.current_index < g.step_count then
      if g.current_index + 1 < g.step_count then
        .ok ({ g with current_index := g.current_index + 1, nudges_sent := 0 }, .AdvanceStep)
      else .ok ({ g with state := .Satisfied, nudges_sent := 0 }, .CompleteGoal)
    else .error .InvalidGoalSpec
  | .nudge p =>
    if ¬ Quiet p g.grace_ms then .error .NotQuiescent
    else if g.nudges_sent < g.max_nudges then
      if g.nudges_sent + 1 < g.max_nudges then
        .ok ({ g with nudges_sent := g.nudges_sent + 1 }, .SendNudge)
      else .ok ({ g with state := .Exhausted, nudges_sent := g.nudges_sent + 1 }, .EmitStalled)
    else .error .InvalidGoalSpec

def Terminal (g : Chain) := g.state = .Satisfied ∨ g.state = .Exhausted

theorem started {n m d g} (h : start n m d = .ok g) :
    ValidGoalChain g ∧ g.state = .Active := by
  unfold start at h
  split at h <;> cases h
  simp [ValidGoalChain]
  omega

theorem decreases {g t : Chain} {op a} (v : ValidGoalChain g) (h : step g op = .ok (t, a)) :
    ValidGoalChain t ∧ rank t < rank g ∧ (t.state = .Active ∨ Terminal t) ∧
    t.step_count = g.step_count ∧ t.max_nudges = g.max_nudges ∧ t.grace_ms = g.grace_ms := by
  have ha : g.state = .Active := by
    by_contra hn
    simp [step, hn] at h
  obtain ⟨hs, hm, hd, hv⟩ := v
  obtain ⟨hi, hn⟩ := hv ha
  have advance (hnext : g.current_index + 1 < g.step_count) :
      (g.step_count - 1 - (g.current_index + 1)) * g.max_nudges + g.max_nudges =
        (g.step_count - 1 - g.current_index) * g.max_nudges := by
    rw [← Nat.succ_mul]
    congr 1
    omega
  cases op <;> simp [step, ha, hi, hn] at h <;>
    split_ifs at h <;> simp at h <;> rcases h with ⟨rfl, rfl⟩ <;>
    simp [ValidGoalChain, rank, Terminal, ha, hs, hm, hd, hi] <;>
    (try have he := advance (by omega)) <;> omega

-- The second projection counts admitted operations only. There is no reset inside a chain.
def stepTrace : Chain → List Op → Chain × Nat
  | g, [] => (g, 0)
  | g, c :: cs => match step g c with
    | .error _ => stepTrace g cs
    | .ok (t, _) => ((stepTrace t cs).1, (stepTrace t cs).2 + 1)

theorem refusal {g c e} (h : step g c = .error e) (cs : List Op) :
    stepTrace g (c :: cs) = stepTrace g cs := by rw [stepTrace, h]

theorem bound (g : Chain) (cs : List Op) (v : ValidGoalChain g)
    (live : g.state = .Active ∨ Terminal g) :
    ValidGoalChain (stepTrace g cs).1 ∧
    (stepTrace g cs).2 + rank (stepTrace g cs).1 ≤ rank g ∧
    ((stepTrace g cs).1.state = .Active ∨ Terminal (stepTrace g cs).1) := by
  induction cs generalizing g with
  | nil => exact ⟨v, by simp [stepTrace], live⟩
  | cons c cs ih =>
    rw [stepTrace]
    cases h : step g c with
    | error => exact ih g v live
    | ok o =>
      obtain ⟨t, a⟩ := o
      obtain ⟨vt, lt, active, _⟩ := decreases v h
      obtain ⟨u, b, l⟩ := ih t vt active
      exact ⟨u, by
        change (stepTrace t cs).2 + 1 + rank (stepTrace t cs).1 ≤ rank g
        omega, l⟩

theorem termination {n m d g} (h : start n m d = .ok g) (cs : List Op) :
    ValidGoalChain (stepTrace g cs).1 ∧ (stepTrace g cs).2 ≤ rank g ∧
    (rank g ≤ (stepTrace g cs).2 → Terminal (stepTrace g cs).1) := by
  obtain ⟨v, ha⟩ := started h
  obtain ⟨vt, b, active⟩ := bound g cs v (.inl ha)
  refine ⟨vt, by omega, fun hcount => ?_⟩
  rcases active with a | t
  · have hn := (vt.2.2.2 a).2
    have hpos : 0 < rank (stepTrace g cs).1 := by
      simp only [rank, a, ↓reduceIte]
      omega
    omega
  · exact t

end GoalSpec
end SanctuaryCore
