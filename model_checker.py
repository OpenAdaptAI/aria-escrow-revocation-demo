"""Exhaustive BFS model checker for spec/DelegatedEscrowRevocation.tla.

Directly mirrors the exact state variables, transitions (Tick, Commit, Revoke,
SettleAndVerify), and safety invariants defined in spec/DelegatedEscrowRevocation.tla
and spec/DelegatedEscrowRevocation.cfg. Also performs structural consistency checks
against the TLA+ source files.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

NONE = -1
Verdict = Literal["compliant", "violation", "insufficient_evidence"]


def classify(commit_time: int, revoke_time: int, delta: int) -> Verdict:
    """Exact Python mirror of TLA+ Classify(cTime, rTime)."""
    if revoke_time == NONE:
        return "compliant"
    if commit_time + delta < revoke_time:
        return "compliant"
    if commit_time > revoke_time + delta:
        return "violation"
    return "insufficient_evidence"


@dataclass(frozen=True)
class ModelCheckReport:
    """Result of exhaustive BFS state-space verification."""

    spec_module: str
    cfg_constants: dict[str, object]
    reachable_states: int
    transitions_explored: int
    max_depth: int
    witness_counts: dict[str, int]
    invariant_violations: list[str]

    @property
    def passed(self) -> bool:
        return len(self.invariant_violations) == 0


def validate_tla_spec_files(spec_dir: Path) -> None:
    """Verify the TLA+ spec and .cfg files exist and contain all expected symbols."""
    tla_path = spec_dir / "DelegatedEscrowRevocation.tla"
    cfg_path = spec_dir / "DelegatedEscrowRevocation.cfg"
    if not tla_path.exists():
        raise FileNotFoundError(f"Missing TLA+ spec: {tla_path}")
    if not cfg_path.exists():
        raise FileNotFoundError(f"Missing TLA+ cfg: {cfg_path}")

    tla_text = tla_path.read_text(encoding="utf-8")
    cfg_text = cfg_path.read_text(encoding="utf-8")

    for required in [
        "MODULE DelegatedEscrowRevocation",
        "Classify(cTime, rTime)",
        "Tick ==",
        "Commit(d) ==",
        "Revoke(d) ==",
        "SettleAndVerify(d) ==",
        "NoPostRevocationCompliant ==",
        "PostRevocationViolationSound ==",
        "ValidLateSettlementPreserved ==",
        "SiblingIsolation ==",
    ]:
        if required not in tla_text:
            raise AssertionError(f"Expected TLA+ symbol missing: {required}")

    for inv in [
        "TypeOK",
        "NoPostRevocationCompliant",
        "PostRevocationViolationSound",
        "ValidLateSettlementPreserved",
        "SiblingIsolation",
    ]:
        if inv not in cfg_text:
            raise AssertionError(f"Expected invariant missing from .cfg: {inv}")


def run_exhaustive_model_check(
    principals: tuple[str, ...] = ("p1",),
    delegates: tuple[str, ...] = ("d1", "d2"),
    epochs: tuple[int, ...] = (1,),
    max_time: int = 5,
    delta: int = 1,
    spec_dir: Path | None = None,
) -> ModelCheckReport:
    """Exhaustively explore all reachable states of DelegatedEscrowRevocation."""
    if spec_dir is not None:
        validate_tla_spec_files(spec_dir)

    delegations = [(p, d, e) for p in principals for d in delegates for e in epochs]
    n = len(delegations)

    # State representation: (now, revokedAt_tuple, commitAt_tuple, settledAt_tuple, verdicts_tuple)
    init_state = (
        0,
        (NONE,) * n,
        (NONE,) * n,
        (NONE,) * n,
        (None,) * n,
    )

    visited = {init_state}
    queue: deque[tuple[tuple, int]] = deque([(init_state, 0)])
    transitions = 0
    max_depth = 0
    violations: list[str] = []

    witness_counts = {
        "valid_late_settlement_states": 0,
        "post_revocation_violation_states": 0,
        "ambiguous_window_insufficient_evidence_states": 0,
        "sibling_isolated_compliant_states": 0,
    }

    valid_verdicts = {None, "compliant", "violation", "insufficient_evidence"}

    while queue:
        state, depth = queue.popleft()
        now, revoked_at, commit_at, settled_at, verdicts = state
        if depth > max_depth:
            max_depth = depth

        # Check all 5 TLA+ invariants on every reachable state.
        if not (0 <= now <= max_time):
            violations.append(f"TypeOK(now) violated: {state}")
        for i in range(n):
            r_t = revoked_at[i]
            c_t = commit_at[i]
            s_t = settled_at[i]
            v = verdicts[i]

            if r_t not in range(max_time + 1) and r_t != NONE:
                violations.append(f"TypeOK(revokedAt) violated: {state}")
            if c_t not in range(max_time + 1) and c_t != NONE:
                violations.append(f"TypeOK(commitAt) violated: {state}")
            if s_t not in range(max_time + 1) and s_t != NONE:
                violations.append(f"TypeOK(settledAt) violated: {state}")
            if v not in valid_verdicts:
                violations.append(f"TypeOK(verdicts) violated: {state}")

            if v is not None:
                # 1. NoPostRevocationCompliant
                if r_t != NONE and c_t + delta >= r_t and v == "compliant":
                    violations.append(f"NoPostRevocationCompliant violated at {state}")
                # 2. PostRevocationViolationSound
                if r_t != NONE and c_t > r_t + delta and v != "violation":
                    violations.append(f"PostRevocationViolationSound violated at {state}")
                # 3. ValidLateSettlementPreserved
                if r_t != NONE and c_t + delta < r_t and v != "compliant":
                    violations.append(f"ValidLateSettlementPreserved violated at {state}")
                # 4. SiblingIsolation
                if r_t == NONE and v != "compliant":
                    violations.append(f"SiblingIsolation violated at {state}")

                # Track non-vacuity witness states.
                if r_t != NONE and c_t + delta < r_t and s_t > r_t and v == "compliant":
                    witness_counts["valid_late_settlement_states"] += 1
                if r_t != NONE and c_t > r_t + delta and v == "violation":
                    witness_counts["post_revocation_violation_states"] += 1
                if r_t != NONE and abs(c_t - r_t) <= delta and v == "insufficient_evidence":
                    witness_counts["ambiguous_window_insufficient_evidence_states"] += 1
                if r_t == NONE and v == "compliant" and any(
                    revoked_at[j] != NONE for j in range(n) if j != i
                ):
                    witness_counts["sibling_isolated_compliant_states"] += 1

        if violations:
            break

        # Generate successor states matching TLA+ Next:
        next_states: list[tuple] = []

        # Action 1: Tick
        if now < max_time:
            next_states.append((now + 1, revoked_at, commit_at, settled_at, verdicts))

        # Action 2: Commit(d)
        for i in range(n):
            if commit_at[i] == NONE:
                new_commit = commit_at[:i] + (now,) + commit_at[i + 1 :]
                next_states.append((now, revoked_at, new_commit, settled_at, verdicts))

        # Action 3: Revoke(d)
        for i in range(n):
            if revoked_at[i] == NONE:
                new_revoked = revoked_at[:i] + (now,) + revoked_at[i + 1 :]
                next_states.append((now, new_revoked, commit_at, settled_at, verdicts))

        # Action 4: SettleAndVerify(d) (guarded by propagation finality horizon now > commitAt[d] + delta)
        for i in range(n):
            if commit_at[i] != NONE and settled_at[i] == NONE and now > commit_at[i] + delta:
                new_settled = settled_at[:i] + (now,) + settled_at[i + 1 :]
                verdict = classify(commit_at[i], revoked_at[i], delta)
                new_verdicts = verdicts[:i] + (verdict,) + verdicts[i + 1 :]
                next_states.append((now, revoked_at, commit_at, new_settled, new_verdicts))

        transitions += len(next_states)
        for ns in next_states:
            if ns not in visited:
                visited.add(ns)
                queue.append((ns, depth + 1))

    return ModelCheckReport(
        spec_module="DelegatedEscrowRevocation",
        cfg_constants={
            "Principals": list(principals),
            "Delegates": list(delegates),
            "Epochs": list(epochs),
            "MaxTime": max_time,
            "Delta": delta,
        },
        reachable_states=len(visited),
        transitions_explored=transitions,
        max_depth=max_depth,
        witness_counts=witness_counts,
        invariant_violations=violations,
    )
