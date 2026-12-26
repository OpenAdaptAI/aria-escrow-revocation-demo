------------------------ MODULE DelegatedEscrowRevocation ------------------------
EXTENDS Naturals, FiniteSets

(***************************************************************************)
(* Formal safety specification for delegated Arena slot-key revocation     *)
(* with late-settlement support (10:01 commit / 10:02 revoke / 10:03       *)
(* settle) and bounded revocation propagation / clock uncertainty Delta.   *)
(*                                                                         *)
(* Key safety property: No commitment ordered after revocation (or within  *)
(* the bounded propagation ambiguity window Delta) ever receives a         *)
(* "compliant" verdict.                                                    *)
(***************************************************************************)

CONSTANTS
    Principals,   \* Set of delegator principals (e.g. {"p1"})
    Delegates,    \* Set of delegated slot keys / brokers (e.g. {"d1", "d2"})
    Epochs,       \* Set of delegation epochs (e.g. {1})
    MaxTime,      \* Finite discrete time horizon (e.g. 5)
    Delta,        \* Bounded revocation propagation / clock-skew uncertainty (e.g. 1)
    NONE          \* Sentinel value for unrevoked / unsettled / unverified

ASSUME Delta \in Nat /\ MaxTime \in Nat

Delegations == Principals \X Delegates \X Epochs
Times == 0..MaxTime
VerdictValues == {"compliant", "violation", "insufficient_evidence"}

VARIABLES
    now,          \* Discrete global logical clock in 0..MaxTime
    revokedAt,    \* Function [Delegations -> Times \cup {NONE}]
    commitAt,     \* Function [Delegations -> Times \cup {NONE}]
    settledAt,    \* Function [Delegations -> Times \cup {NONE}]
    verdicts      \* Function [Delegations -> VerdictValues \cup {NONE}]

vars == <<now, revokedAt, commitAt, settledAt, verdicts>>

-----------------------------------------------------------------------------
(* Deterministic verdict classification under bounded uncertainty Delta.   *)
(*                                                                         *)
(* Case 1: Delegation unrevoked -> "compliant".                            *)
(* Case 2: commitTime + Delta < revokeTime -> "compliant" (valid late      *)
(*         settlement: commitment strictly preceded revocation).           *)
(* Case 3: commitTime > revokeTime + Delta -> "violation" (unauthorised    *)
(*         post-revocation commitment).                                    *)
(* Case 4: |commitTime - revokeTime| <= Delta -> "insufficient_evidence"   *)
(*         (ambiguous ordering inside propagation window; fail-closed).    *)
-----------------------------------------------------------------------------
Classify(cTime, rTime) ==
    IF rTime = NONE THEN
        "compliant"
    ELSE IF cTime + Delta < rTime THEN
        "compliant"
    ELSE IF cTime > rTime + Delta THEN
        "violation"
    ELSE
        "insufficient_evidence"

-----------------------------------------------------------------------------
(* Initial state                                                           *)
-----------------------------------------------------------------------------
Init ==
    /\ now = 0
    /\ revokedAt = [d \in Delegations |-> NONE]
    /\ commitAt  = [d \in Delegations |-> NONE]
    /\ settledAt = [d \in Delegations |-> NONE]
    /\ verdicts  = [d \in Delegations |-> NONE]

-----------------------------------------------------------------------------
(* State transitions                                                       *)
-----------------------------------------------------------------------------
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<revokedAt, commitAt, settledAt, verdicts>>

Commit(d) ==
    /\ d \in Delegations
    /\ commitAt[d] = NONE
    /\ commitAt' = [commitAt EXCEPT ![d] = now]
    /\ UNCHANGED <<now, revokedAt, settledAt, verdicts>>

Revoke(d) ==
    /\ d \in Delegations
    /\ revokedAt[d] = NONE
    /\ revokedAt' = [revokedAt EXCEPT ![d] = now]
    /\ UNCHANGED <<now, commitAt, settledAt, verdicts>>

(* SettleAndVerify requires the propagation horizon after commitment to    *)
(* have elapsed (now > commitAt[d] + Delta) before finalizing a verdict.   *)
(* Without this guard, an early settlement could issue "compliant" before  *)
(* a concurrent revocation within Delta is observed on the revocation log. *)
SettleAndVerify(d) ==
    /\ d \in Delegations
    /\ commitAt[d] # NONE
    /\ settledAt[d] = NONE
    /\ now > commitAt[d] + Delta
    /\ settledAt' = [settledAt EXCEPT ![d] = now]
    /\ verdicts'  = [verdicts EXCEPT ![d] = Classify(commitAt[d], revokedAt[d])]
    /\ UNCHANGED <<now, revokedAt, commitAt>>

Next ==
    \/ Tick
    \/ \E d \in Delegations : Commit(d)
    \/ \E d \in Delegations : Revoke(d)
    \/ \E d \in Delegations : SettleAndVerify(d)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants                                                       *)
-----------------------------------------------------------------------------
TypeOK ==
    /\ now \in Times
    /\ revokedAt \in [Delegations -> Times \cup {NONE}]
    /\ commitAt  \in [Delegations -> Times \cup {NONE}]
    /\ settledAt \in [Delegations -> Times \cup {NONE}]
    /\ verdicts  \in [Delegations -> VerdictValues \cup {NONE}]

(* Primary safety theorem: no commitment ordered at/after revocation -- or *)
(* within propagation uncertainty Delta -- can ever be marked "compliant". *)
NoPostRevocationCompliant ==
    \A d \in Delegations :
        (verdicts[d] # NONE /\ revokedAt[d] # NONE /\ commitAt[d] + Delta >= revokedAt[d])
            => verdicts[d] # "compliant"

(* Post-revocation commitments strictly beyond Delta are always flagged    *)
(* as definite "violation" once settled.                                   *)
PostRevocationViolationSound ==
    \A d \in Delegations :
        (verdicts[d] # NONE /\ revokedAt[d] # NONE /\ commitAt[d] > revokedAt[d] + Delta)
            => verdicts[d] = "violation"

(* Valid late settlement (e.g. 10:01 commit / 10:02 revoke / 10:03 settle) *)
(* strictly preceding revocation by > Delta always remains "compliant".    *)
ValidLateSettlementPreserved ==
    \A d \in Delegations :
        (verdicts[d] # NONE /\ revokedAt[d] # NONE /\ commitAt[d] + Delta < revokedAt[d])
            => verdicts[d] = "compliant"

(* Sibling isolation: revoking one delegate key never invalidates an       *)
(* unrevoked sibling delegate under the same principal and epoch.          *)
SiblingIsolation ==
    \A d \in Delegations :
        (verdicts[d] # NONE /\ revokedAt[d] = NONE)
            => verdicts[d] = "compliant"

=============================================================================
