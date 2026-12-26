"""Downstream Arena counterparty agent consuming signed escrow revocation verdicts.

Verifies Ed25519 Report signatures before updating local counterparty policy:
  - `tampered`: immediately blocks the delegation (`BLOCK_TAMPERED`) due to evidence corruption.
  - `violation`: automatically blocks further transactions with the revoked delegator key (`BLOCK_REVOKED`).
  - `unresolved`: fail-closed quarantine (`HOLD_UNRESOLVED`), holding transactions pending audit.
  - `compliant`: permits ongoing transactions (`ALLOW`, e.g., unaffected sibling delegations).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from verifier import SignedReportVerdict, verify_signed_report

PolicyDecision = Literal["ALLOW", "BLOCK_REVOKED", "BLOCK_TAMPERED", "HOLD_UNRESOLVED"]


class SignatureVerificationError(ValueError):
    """Raised when an incoming Report verdict fails cryptographic verification."""


@dataclass(frozen=True)
class CounterpartyActionResult:
    """Decision rendered by the counterparty agent for a proposed transaction."""

    delegation_id: str
    decision: PolicyDecision
    reason: str


class ArenaCounterpartyAgent:
    """Downstream counterparty consuming signed verifier Reports."""

    def __init__(self, trusted_verifier_pubkey_hex: str) -> None:
        self.trusted_verifier_pubkey_hex = trusted_verifier_pubkey_hex
        self.blocked_tampered_delegations: dict[str, str] = {}
        self.blocked_delegations: dict[str, str] = {}
        self.held_delegations: dict[str, str] = {}
        self.ingested_reports: list[str] = []

    def ingest_verdict(self, signed_verdict: SignedReportVerdict) -> dict[str, str]:
        """Verify cryptographic signature and update counterparty block/hold lists."""
        if not verify_signed_report(
            signed_verdict, expected_pubkey_hex=self.trusted_verifier_pubkey_hex
        ):
            raise SignatureVerificationError(
                "Rejected verdict report: invalid signature or untrusted verifier key"
            )

        report = signed_verdict.report
        delegation_id = report["delegation_id"]
        verdict = report["verdict"]
        scenario_id = report["scenario_id"]
        self.ingested_reports.append(scenario_id)

        if verdict == "tampered":
            self.blocked_tampered_delegations[delegation_id] = (
                f"Blocked due to signed tampered-evidence report ({report['commitment_id']})"
            )
            action = "blocked_tampered"
        elif verdict == "violation":
            self.blocked_delegations[delegation_id] = (
                f"Blocked due to signed violation report ({report['commitment_id']})"
            )
            action = "blocked_delegation"
        elif verdict == "unresolved":
            self.held_delegations[delegation_id] = (
                f"Fail-closed hold due to unresolved propagation window ({report['commitment_id']})"
            )
            action = "held_delegation_fail_closed"
        elif verdict == "compliant":
            action = "allowed_compliant"
        else:
            raise ValueError(f"Unknown verdict value: {verdict}")

        return {
            "scenario_id": scenario_id,
            "delegation_id": delegation_id,
            "verdict": verdict,
            "policy_action": action,
        }

    def evaluate_new_transaction(self, delegation_id: str) -> CounterpartyActionResult:
        """Decide whether to transact with a given delegated Arena slot key."""
        if delegation_id in self.blocked_tampered_delegations:
            return CounterpartyActionResult(
                delegation_id=delegation_id,
                decision="BLOCK_TAMPERED",
                reason=self.blocked_tampered_delegations[delegation_id],
            )
        if delegation_id in self.blocked_delegations:
            return CounterpartyActionResult(
                delegation_id=delegation_id,
                decision="BLOCK_REVOKED",
                reason=self.blocked_delegations[delegation_id],
            )
        if delegation_id in self.held_delegations:
            return CounterpartyActionResult(
                delegation_id=delegation_id,
                decision="HOLD_UNRESOLVED",
                reason=self.held_delegations[delegation_id],
            )
        return CounterpartyActionResult(
            delegation_id=delegation_id,
            decision="ALLOW",
            reason="Delegation has no tampering alerts, revocation violations, or unresolved holds",
        )
