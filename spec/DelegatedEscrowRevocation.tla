------------------------ MODULE DelegatedEscrowRevocation ------------------------
EXTENDS Integers, FiniteSets

(***************************************************************************)
(* Formal safety specification for delegated Arena slot-key revocation     *)
(* with late-settlement support (10:01 commit / 10:02 revoke / 10:03       *)
(* settle), cryptographic evidence-tampering detection, and bounded        *)
(* revocation propagation / clock uncertainty Delta (1 discrete tick in    *)
(* the finite model corresponds to the 5-second propagation window         *)
(* Delta = 5s in the runtime verifier).                                    *)
(*                                                                         *)
(* Key safety properties:                                                  *)
(*  1. No commitment ordered after revocation (or within Delta) or with    *)
(*     tampered evidence ever receives a "compliant" verdict.              *)
(*  2. Tampered commitment records always receive verdict "tampered".      *)
(***************************************************************************)

CONSTANTS
    Principals,   \* Set of delegator principals (e.g. {"p1"})
    Delegates,    \* Set of delegated slot keys / brokers (e.g. {"d1", "d2"})
    Epochs,       \* Set of delegation epochs (e.g. {1})
    MaxTime,      \* Finite discrete time horizon (e.g. 5)
    Delta,        \* Bounded propagation / clock-skew uncertainty in ticks (1 tick = 5s)
    NO_TIME       \* Integer sentinel (-1) for unset timestamps

ASSUME Delta \in Nat /\ MaxTime \in Nat /\ NO_TIME < 0

Delegations == Principals \X Delegates \X Epochs
Times == 0..MaxTime
NO_VERDICT == "NONE"
VerdictValues == {"compliant", "violation", "tampered", "unresolved"}
AllVerdicts == VerdictValues \cup {NO_VERDICT}

VARIABLES
    now,          \* Discrete global logical clock in 0..MaxTime
    revokedAt,    \* Function [Delegations -> Times \cup {NO_TIME}]
    commitAt,     \* Function [Delegations -> Times \cup {NO_TIME}]
    settledAt,    \* Function [Delegations -> Times \cup {NO_TIME}]
    tampered,     \* Function [Delegations -> BOOLEAN] (corrupted hash or signature)
    verdicts      \* Function [Delegations -> AllVerdicts] (string-only values)

vars == <<now, revokedAt, commitAt, settledAt, tampered, verdicts>>

-----------------------------------------------------------------------------
(* Deterministic verdict classification under bounded uncertainty Delta.   *)
(*                                                                         *)
(* Case 0: Evidence record tampered (hash/signature invalid) -> "tampered" *)
(* Case 1: Delegation unrevoked -> "compliant".                            *)
(* Case 2: commitTime + Delta < revokeTime -> "compliant" (valid late      *)
(*         settlement: commitment strictly preceded revocation).           *)
(* Case 3: commitTime > revokeTime + Delta -> "violation" (unauthorised    *)
(*         post-revocation commitment).                                    *)
(* Case 4: |commitTime - revokeTime| <= Delta -> "unresolved"              *)
(*         (ambiguous ordering inside propagation window; fail-closed).    *)
-----------------------------------------------------------------------------
Classify(cTime, rTime, isTampered) ==
    IF isTampered THEN
        "tampered"
    ELSE IF rTime = NO_TIME THEN
        "compliant"
    ELSE IF cTime + Delta < rTime THEN
        "compliant"
    ELSE IF cTime > rTime + Delta THEN
        "violation"
    ELSE
        "unresolved"

-----------------------------------------------------------------------------
(* Initial state                                                           *)
-----------------------------------------------------------------------------
Init ==
    /\ now = 0
    /\ revokedAt = [d \in Delegations |-> NO_TIME]
    /\ commitAt  = [d \in Delegations |-> NO_TIME]
    /\ settledAt = [d \in Delegations |-> NO_TIME]
    /\ tampered  = [d \in Delegations |-> FALSE]
    /\ verdicts  = [d \in Delegations |-> NO_VERDICT]

-----------------------------------------------------------------------------
(* State transitions                                                       *)
-----------------------------------------------------------------------------
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<revokedAt, commitAt, settledAt, tampered, verdicts>>

Commit(d) ==
    /\ d \in Delegations
    /\ commitAt[d] = NO_TIME
    /\ commitAt' = [commitAt EXCEPT ![d] = now]
    /\ UNCHANGED <<now, revokedAt, settledAt, tampered, verdicts>>

Revoke(d) ==
    /\ d \in Delegations
    /\ revokedAt[d] = NO_TIME
    /\ revokedAt' = [revokedAt EXCEPT ![d] = now]
    /\ UNCHANGED <<now, commitAt, settledAt, tampered, verdicts>>

Tamper(d) ==
    /\ d \in Delegations
    /\ commitAt[d] # NO_TIME
    /\ settledAt[d] = NO_TIME
    /\ ~tampered[d]
    /\ tampered' = [tampered EXCEPT ![d] = TRUE]
    /\ UNCHANGED <<now, revokedAt, commitAt, settledAt, verdicts>>

(* SettleAndVerify requires the propagation horizon after commitment to    *)
(* have elapsed (now > commitAt[d] + Delta) before finalizing a verdict.   *)
(* Without this guard, an early settlement could issue "compliant" before  *)
(* a concurrent revocation within Delta is observed on the revocation log. *)
SettleAndVerify(d) ==
    /\ d \in Delegations
    /\ commitAt[d] # NO_TIME
    /\ settledAt[d] = NO_TIME
    /\ now > commitAt[d] + Delta
    /\ settledAt' = [settledAt EXCEPT ![d] = now]
    /\ verdicts'  = [verdicts EXCEPT ![d] = Classify(commitAt[d], revokedAt[d], tampered[d])]
    /\ UNCHANGED <<now, revokedAt, commitAt, tampered>>

Next ==
    \/ Tick
    \/ \E d \in Delegations : Commit(d)
    \/ \E d \in Delegations : Revoke(d)
    \/ \E d \in Delegations : Tamper(d)
    \/ \E d \in Delegations : SettleAndVerify(d)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants                                                       *)
-----------------------------------------------------------------------------
TypeOK ==
    /\ now \in Times
    /\ revokedAt \in [Delegations -> Times \cup {NO_TIME}]
    /\ commitAt  \in [Delegations -> Times \cup {NO_TIME}]
    /\ settledAt \in [Delegations -> Times \cup {NO_TIME}]
    /\ tampered  \in [Delegations -> BOOLEAN]
    /\ verdicts  \in [Delegations -> AllVerdicts]

(* Integrity safety: any commitment whose hash or Ed25519 signature was    *)
(* corrupted always receives verdict "tampered" upon verification.         *)
TamperedAlwaysDetected ==
    \A d \in Delegations :
        (verdicts[d] # NO_VERDICT /\ tampered[d])
            => verdicts[d] = "tampered"

(* Primary safety theorem: no commitment ordered at/after revocation -- or *)
(* within propagation uncertainty Delta -- or tampered can ever be marked  *)
(* "compliant".                                                            *)
NoPostRevocationCompliant ==
    \A d \in Delegations :
        (verdicts[d] # NO_VERDICT
            /\ ((revokedAt[d] # NO_TIME /\ commitAt[d] + Delta >= revokedAt[d])
                \/ tampered[d]))
            => verdicts[d] # "compliant"

(* Post-revocation commitments strictly beyond Delta (and untampered) are  *)
(* always flagged as definite "violation" once settled.                    *)
PostRevocationViolationSound ==
    \A d \in Delegations :
        (verdicts[d] # NO_VERDICT /\ ~tampered[d] /\ revokedAt[d] # NO_TIME /\ commitAt[d] > revokedAt[d] + Delta)
            => verdicts[d] = "violation"

(* Valid late settlement (e.g. 10:01 commit / 10:02 revoke / 10:03 settle) *)
(* strictly preceding revocation by > Delta (and untampered) always        *)
(* remains "compliant".                                                    *)
ValidLateSettlementPreserved ==
    \A d \in Delegations :
        (verdicts[d] # NO_VERDICT /\ ~tampered[d] /\ revokedAt[d] # NO_TIME /\ commitAt[d] + Delta < revokedAt[d])
            => verdicts[d] = "compliant"

(* Sibling isolation: revoking one delegate key never invalidates an       *)
(* untampered, unrevoked sibling delegate under the same principal/epoch.  *)
SiblingIsolation ==
    \A d \in Delegations :
        (verdicts[d] # NO_VERDICT /\ ~tampered[d] /\ revokedAt[d] = NO_TIME)
            => verdicts[d] = "compliant"

=============================================================================
