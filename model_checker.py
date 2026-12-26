"""Exhaustive Python BFS state-space mirror of spec/DelegatedEscrowRevocation.tla.

Directly mirrors the state variables, transitions (Tick, Commit, Revoke, Tamper,
SettleAndVerify), and safety invariants defined in spec/DelegatedEscrowRevocation.tla
and spec/DelegatedEscrowRevocation.cfg. Also performs structural consistency checks
against the TLA+ source files.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

NO_TIME = -1
NO_VERDICT = "NONE"
Verdict = Literal["compliant", "violation", "tampered", "unresolved"]


def classify(
    commit_time: int,
    revoke_time: int,
    delta: int,
    is_tampered: bool = False,
) -> Verdict:
    """Exact Python mirror of TLA+ Classify(cTime, rTime, isTampered)."""
    if is_tampered:
        return "tampered"
    if revoke_time == NO_TIME:
        return "compliant"
    if commit_time + delta < revoke_time:
        return "compliant"
    if commit_time > revoke_time + delta:
        return "violation"
    return "unresolved"


@dataclass(frozen=True)
class ModelCheckReport:
    """Result of exhaustive Python BFS state-space exploration."""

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
        'NO_VERDICT == "NONE"',
        'VerdictValues == {"compliant", "violation", "tampered", "unresolved"}',
        "Classify(cTime, rTime, isTampered)",
        "Tick ==",
        "Commit(d) ==",
        "Revoke(d) ==",
        "Tamper(d) ==",
        "SettleAndVerify(d) ==",
        "TamperedAlwaysDetected ==",
        "NoPostRevocationCompliant ==",
        "PostRevocationViolationSound ==",
        "ValidLateSettlementPreserved ==",
        "SiblingIsolation ==",
    ]:
        if required not in tla_text:
            raise AssertionError(f"Expected TLA+ symbol missing: {required}")

    for inv in [
        "TypeOK",
        "TamperedAlwaysDetected",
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
    """Exhaustively explore all reachable states of DelegatedEscrowRevocation via BFS."""
    if spec_dir is not None:
        validate_tla_spec_files(spec_dir)

    delegations = [(p, d, e) for p in principals for d in delegates for e in epochs]
    n = len(delegations)

    # State: (now, revokedAt_tuple, commitAt_tuple, settledAt_tuple, tampered_tuple, verdicts_tuple)
    init_state = (
        0,
        (NO_TIME,) * n,
        (NO_TIME,) * n,
        (NO_TIME,) * n,
        (False,) * n,
        (NO_VERDICT,) * n,
    )

    visited = {init_state}
    queue: deque[tuple[tuple, int]] = deque([(init_state, 0)])
    transitions = 0
    max_depth = 0
    violations: list[str] = []

    witness_counts = {
        "valid_late_settlement_states": 0,
        "post_revocation_violation_states": 0,
        "ambiguous_window_unresolved_states": 0,
        "tampered_evidence_detected_states": 0,
        "sibling_isolated_compliant_states": 0,
    }

    valid_verdicts = {NO_VERDICT, "compliant", "violation", "tampered", "unresolved"}

    while queue:
        state, depth = queue.popleft()
        now, revoked_at, commit_at, settled_at, tampered, verdicts = state
        if depth > max_depth:
            max_depth = depth

        # Check all 6 TLA+ invariants on every reachable state.
        if not (0 <= now <= max_time):
            violations.append(f"TypeOK(now) violated: {state}")
        for i in range(n):
            r_t = revoked_at[i]
            c_t = commit_at[i]
            s_t = settled_at[i]
            tamp = tampered[i]
            v = verdicts[i]

            if r_t not in range(max_time + 1) and r_t != NO_TIME:
                violations.append(f"TypeOK(revokedAt) violated: {state}")
            if c_t not in range(max_time + 1) and c_t != NO_TIME:
                violations.append(f"TypeOK(commitAt) violated: {state}")
            if s_t not in range(max_time + 1) and s_t != NO_TIME:
                violations.append(f"TypeOK(settledAt) violated: {state}")
            if not isinstance(tamp, bool):
                violations.append(f"TypeOK(tampered) violated: {state}")
            if v not in valid_verdicts:
                violations.append(f"TypeOK(verdicts) violated: {state}")

            if v != NO_VERDICT:
                # 1. TamperedAlwaysDetected
                if tamp and v != "tampered":
                    violations.append(f"TamperedAlwaysDetected violated at {state}")
                # 2. NoPostRevocationCompliant
                if ((r_t != NO_TIME and c_t + delta >= r_t) or tamp) and v == "compliant":
                    violations.append(f"NoPostRevocationCompliant violated at {state}")
                # 3. PostRevocationViolationSound
                if not tamp and r_t != NO_TIME and c_t > r_t + delta and v != "violation":
                    violations.append(f"PostRevocationViolationSound violated at {state}")
                # 4. ValidLateSettlementPreserved
                if not tamp and r_t != NO_TIME and c_t + delta < r_t and v != "compliant":
                    violations.append(f"ValidLateSettlementPreserved violated at {state}")
                # 5. SiblingIsolation
                if not tamp and r_t == NO_TIME and v != "compliant":
                    violations.append(f"SiblingIsolation violated at {state}")

                # Track non-vacuity witness states.
                if tamp and v == "tampered":
                    witness_counts["tampered_evidence_detected_states"] += 1
                if not tamp and r_t != NO_TIME and c_t + delta < r_t and s_t > r_t and v == "compliant":
                    witness_counts["valid_late_settlement_states"] += 1
                if not tamp and r_t != NO_TIME and c_t > r_t + delta and v == "violation":
                    witness_counts["post_revocation_violation_states"] += 1
                if not tamp and r_t != NO_TIME and abs(c_t - r_t) <= delta and v == "unresolved":
                    witness_counts["ambiguous_window_unresolved_states"] += 1
                if (
                    not tamp
                    and r_t == NO_TIME
                    and v == "compliant"
                    and any(revoked_at[j] != NO_TIME for j in range(n) if j != i)
                ):
                    witness_counts["sibling_isolated_compliant_states"] += 1

        if violations:
            break

        # Generate successor states matching TLA+ Next:
        next_states: list[tuple] = []

        # Action 1: Tick
        if now < max_time:
            next_states.append((now + 1, revoked_at, commit_at, settled_at, tampered, verdicts))

        # Action 2: Commit(d)
        for i in range(n):
            if commit_at[i] == NO_TIME:
                new_commit = commit_at[:i] + (now,) + commit_at[i + 1 :]
                next_states.append((now, revoked_at, new_commit, settled_at, tampered, verdicts))

        # Action 3: Revoke(d)
        for i in range(n):
            if revoked_at[i] == NO_TIME:
                new_revoked = revoked_at[:i] + (now,) + revoked_at[i + 1 :]
                next_states.append((now, new_revoked, commit_at, settled_at, tampered, verdicts))

        # Action 4: Tamper(d)
        for i in range(n):
            if commit_at[i] != NO_TIME and settled_at[i] == NO_TIME and not tampered[i]:
                new_tampered = tampered[:i] + (True,) + tampered[i + 1 :]
                next_states.append((now, revoked_at, commit_at, settled_at, new_tampered, verdicts))

        # Action 5: SettleAndVerify(d) (guarded by finality horizon now > commitAt[d] + delta)
        for i in range(n):
            if commit_at[i] != NO_TIME and settled_at[i] == NO_TIME and now > commit_at[i] + delta:
                new_settled = settled_at[:i] + (now,) + settled_at[i + 1 :]
                verdict = classify(commit_at[i], revoked_at[i], delta, tampered[i])
                new_verdicts = verdicts[:i] + (verdict,) + verdicts[i + 1 :]
                next_states.append(
                    (now, revoked_at, commit_at, new_settled, tampered, new_verdicts)
                )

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
            "NO_TIME": NO_TIME,
        },
        reachable_states=len(visited),
        transitions_explored=transitions,
        max_depth=max_depth,
        witness_counts=witness_counts,
        invariant_violations=violations,
    )


def format_report_summary(report: ModelCheckReport) -> str:
    """Format a crisp human-readable stdout summary of the BFS state-space check."""
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"Exhaustive Python BFS mirror of spec/{report.spec_module}.tla: {status}",
        f"  Constants: MaxTime={report.cfg_constants['MaxTime']}, "
        f"Delta={report.cfg_constants['Delta']} tick (=5s runtime bound), "
        f"Delegates={report.cfg_constants['Delegates']}",
        f"  Explored:  {report.reachable_states:,} reachable states, "
        f"{report.transitions_explored:,} transitions (max depth {report.max_depth})",
        f"  Violations: {len(report.invariant_violations)} "
        "(TypeOK, TamperedAlwaysDetected, NoPostRevocationCompliant, "
        "PostRevocationViolationSound, ValidLateSettlementPreserved, SiblingIsolation)",
        "  Witnesses: "
        + ", ".join(f"{k}={v:,}" for k, v in report.witness_counts.items()),
    ]
    return "\n".join(lines)


def main() -> None:
    spec_dir = Path(__file__).resolve().parent / "spec"
    report = run_exhaustive_model_check(spec_dir=spec_dir)
    print(format_report_summary(report))
    if not report.passed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
