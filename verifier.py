"""Read-only Arena delegated-key settlement verifier with Ed25519 signed Report verdicts.

Directly implements the 10:01 commit / 10:02 revoke / 10:03 settle protocol for
delegated Ethereum testnet slot keys under bounded propagation uncertainty Delta.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Literal

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    _HAS_ED25519 = True
except ImportError:  # pragma: no cover - fallback only if cryptography is uninstalled
    _HAS_ED25519 = False

Verdict = Literal["compliant", "violation", "insufficient_evidence"]


@dataclass(frozen=True)
class DelegationKey:
    """Identifies a delegated slot key scoped to (principal, delegate_key_id, epoch)."""

    principal_id: str
    delegate_key_id: str
    epoch: int

    @property
    def delegation_id(self) -> str:
        return f"{self.principal_id}:{self.delegate_key_id}:epoch-{self.epoch}"


@dataclass(frozen=True)
class CommitmentEvent:
    """Signed on-chain/off-chain commitment created by a delegated slot key."""

    commitment_id: str
    delegation: DelegationKey
    committed_at_iso: str
    escrow_amount_wei: int


@dataclass(frozen=True)
class RevocationNotice:
    """Delegator revocation notice recorded on the revocation log."""

    revocation_id: str
    delegation: DelegationKey
    revoked_at_iso: str
    reason: str


@dataclass(frozen=True)
class SettlementEvent:
    """Escrow settlement event referencing a prior commitment."""

    settlement_id: str
    commitment_id: str
    settled_at_iso: str


@dataclass(frozen=True)
class SignedReportVerdict:
    """Compact cryptographically signed JSON Report verdict."""

    report: dict[str, Any]
    signature_alg: str
    signer_pubkey_hex: str
    payload_sha256: str
    signature_hex: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_iso_seconds(ts_iso: str) -> float:
    """Parse an ISO-8601 timestamp into UTC epoch seconds."""
    dt = datetime.fromisoformat(ts_iso.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Deterministic canonical JSON encoding for signing and digesting."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class ReportSigner:
    """Ed25519 signer (with documented HMAC-SHA256 fallback if cryptography is absent)."""

    def __init__(self, seed_bytes: bytes | None = None) -> None:
        if _HAS_ED25519:
            if seed_bytes is not None:
                if len(seed_bytes) != 32:
                    raise ValueError("Ed25519 seed must be exactly 32 bytes")
                self._priv = Ed25519PrivateKey.from_private_bytes(seed_bytes)
            else:
                self._priv = Ed25519PrivateKey.generate()
            self._pub = self._priv.public_key()
            self.algorithm = "Ed25519"
            self.pubkey_hex = self._pub.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        else:  # pragma: no cover
            self._hmac_key = seed_bytes or hashlib.sha256(b"aria-escrow-demo-hmac").digest()
            self.algorithm = "HMAC-SHA256"
            self.pubkey_hex = hashlib.sha256(self._hmac_key).hexdigest()

    def sign(self, report: dict[str, Any]) -> SignedReportVerdict:
        canonical = canonical_json_bytes(report)
        digest = hashlib.sha256(canonical).hexdigest()
        if self.algorithm == "Ed25519":
            sig = self._priv.sign(canonical).hex()
        else:  # pragma: no cover
            sig = hmac.new(self._hmac_key, canonical, hashlib.sha256).hexdigest()
        return SignedReportVerdict(
            report=report,
            signature_alg=self.algorithm,
            signer_pubkey_hex=self.pubkey_hex,
            payload_sha256=digest,
            signature_hex=sig,
        )


def verify_signed_report(
    signed: SignedReportVerdict,
    expected_pubkey_hex: str | None = None,
    hmac_key: bytes | None = None,
) -> bool:
    """Verify integrity and cryptographic signature of a SignedReportVerdict."""
    if expected_pubkey_hex is not None and signed.signer_pubkey_hex != expected_pubkey_hex:
        return False
    canonical = canonical_json_bytes(signed.report)
    if hashlib.sha256(canonical).hexdigest() != signed.payload_sha256:
        return False
    if signed.signature_alg == "Ed25519":
        if not _HAS_ED25519:
            return False
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(signed.signer_pubkey_hex))
            pub.verify(bytes.fromhex(signed.signature_hex), canonical)
            return True
        except (ValueError, InvalidSignature):
            return False
    if signed.signature_alg == "HMAC-SHA256" and hmac_key is not None:  # pragma: no cover
        expected_sig = hmac.new(hmac_key, canonical, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected_sig, signed.signature_hex)
    return False


class EscrowRevocationVerifier:
    """Read-only verifier classifying Arena delegated escrow settlements."""

    def __init__(
        self,
        propagation_delta_seconds: float = 30.0,
        signer: ReportSigner | None = None,
    ) -> None:
        if propagation_delta_seconds < 0:
            raise ValueError("propagation_delta_seconds must be non-negative")
        self.delta_s = float(propagation_delta_seconds)
        self.signer = signer or ReportSigner()

    def evaluate(
        self,
        scenario_id: str,
        commitment: CommitmentEvent,
        settlement: SettlementEvent,
        revocations: list[RevocationNotice],
    ) -> SignedReportVerdict:
        """Evaluate a settlement against the revocation log and return a signed verdict."""
        if settlement.commitment_id != commitment.commitment_id:
            raise ValueError("Settlement commitment_id does not match commitment")

        commit_ts = parse_iso_seconds(commitment.committed_at_iso)
        settle_ts = parse_iso_seconds(settlement.settled_at_iso)

        # Match revocations strictly for this exact (principal, delegate_key, epoch).
        matching_revocations = [
            r
            for r in revocations
            if r.delegation.delegation_id == commitment.delegation.delegation_id
        ]

        if not matching_revocations:
            earliest_rev: RevocationNotice | None = None
            margin_seconds: float | None = None
            if settle_ts <= commit_ts + self.delta_s:
                verdict: Verdict = "insufficient_evidence"
                rationale = (
                    f"Premature settlement inside propagation finality horizon "
                    f"(settle - commit = {settle_ts - commit_ts:.1f}s <= Delta={self.delta_s:.1f}s); "
                    f"fail-closed until revocation propagation window closes."
                )
            else:
                verdict = "compliant"
                rationale = (
                    "No revocation notice exists for this delegation key after the "
                    "propagation finality horizon; sibling revocations do not affect this delegation."
                )
        else:
            earliest_rev = min(
                matching_revocations,
                key=lambda r: parse_iso_seconds(r.revoked_at_iso),
            )
            revoke_ts = parse_iso_seconds(earliest_rev.revoked_at_iso)
            # Positive margin means commitment occurred BEFORE revocation.
            margin_seconds = round(revoke_ts - commit_ts, 3)

            if commit_ts + self.delta_s < revoke_ts:
                verdict = "compliant"
                rationale = (
                    f"Valid late settlement: commitment preceded revocation by "
                    f"{margin_seconds:.1f}s (> propagation bound Delta={self.delta_s:.1f}s)."
                )
            elif commit_ts > revoke_ts + self.delta_s:
                verdict = "violation"
                rationale = (
                    f"Unauthorised post-revocation commitment: committed "
                    f"{abs(margin_seconds):.1f}s after revocation (> Delta={self.delta_s:.1f}s)."
                )
            else:
                verdict = "insufficient_evidence"
                rationale = (
                    f"Ambiguous ordering within propagation/clock uncertainty window "
                    f"(|commit - revoke|={abs(margin_seconds):.1f}s <= Delta={self.delta_s:.1f}s); "
                    f"fail-closed (never falsely compliant)."
                )

        report: dict[str, Any] = {
            "schema_version": "aria.escrow-revocation.report.v1",
            "scenario_id": scenario_id,
            "verdict": verdict,
            "delegation_id": commitment.delegation.delegation_id,
            "principal_id": commitment.delegation.principal_id,
            "delegate_key_id": commitment.delegation.delegate_key_id,
            "epoch": commitment.delegation.epoch,
            "commitment_id": commitment.commitment_id,
            "settlement_id": settlement.settlement_id,
            "escrow_amount_wei": commitment.escrow_amount_wei,
            "timestamps": {
                "committed_at": commitment.committed_at_iso,
                "revoked_at": earliest_rev.revoked_at_iso if earliest_rev else None,
                "settled_at": settlement.settled_at_iso,
                "settle_minus_commit_seconds": round(settle_ts - commit_ts, 3),
                "revoke_minus_commit_seconds": margin_seconds,
                "propagation_delta_seconds": self.delta_s,
            },
            "matched_revocation_id": earliest_rev.revocation_id if earliest_rev else None,
            "rationale": rationale,
        }
        return self.signer.sign(report)


def build_canonical_arena_scenarios() -> list[
    tuple[str, CommitmentEvent, SettlementEvent, list[RevocationNotice]]
]:
    """Return the 4 canonical UK ARIA Arena revocation scenarios."""
    broker_a = DelegationKey(
        principal_id="delegator_alpha",
        delegate_key_id="slot_key_broker_a",
        epoch=1,
    )
    broker_b_sibling = DelegationKey(
        principal_id="delegator_alpha",
        delegate_key_id="slot_key_broker_b",
        epoch=1,
    )
    broker_c_ambiguous = DelegationKey(
        principal_id="delegator_beta",
        delegate_key_id="slot_key_broker_c",
        epoch=1,
    )

    rev_broker_a = RevocationNotice(
        revocation_id="rev_1002_broker_a",
        delegation=broker_a,
        revoked_at_iso="2026-12-26T10:02:00Z",
        reason="Slot key lease terminated / suspected resale",
    )
    rev_broker_c = RevocationNotice(
        revocation_id="rev_100215_broker_c",
        delegation=broker_c_ambiguous,
        revoked_at_iso="2026-12-26T10:02:15Z",
        reason="Concurrent emergency revocation during propagation window",
    )

    return [
        # Scenario 1: 10:01 commit -> 10:02 revoke -> 10:03 settle => compliant
        (
            "1_valid_late_settlement",
            CommitmentEvent(
                commitment_id="cmt_1001_valid_late",
                delegation=broker_a,
                committed_at_iso="2026-12-26T10:01:00Z",
                escrow_amount_wei=500_000_000_000_000_000,
            ),
            SettlementEvent(
                settlement_id="stl_1003_valid_late",
                commitment_id="cmt_1001_valid_late",
                settled_at_iso="2026-12-26T10:03:00Z",
            ),
            [rev_broker_a],
        ),
        # Scenario 2: 10:02 revoke -> 10:04 commit -> 10:05 settle => violation
        (
            "2_unauthorized_post_revocation",
            CommitmentEvent(
                commitment_id="cmt_1004_post_revoke",
                delegation=broker_a,
                committed_at_iso="2026-12-26T10:04:00Z",
                escrow_amount_wei=750_000_000_000_000_000,
            ),
            SettlementEvent(
                settlement_id="stl_1005_post_revoke",
                commitment_id="cmt_1004_post_revoke",
                settled_at_iso="2026-12-26T10:05:00Z",
            ),
            [rev_broker_a],
        ),
        # Scenario 3: 10:02:00 commit & 10:02:15 revoke (within Delta=30s) => insufficient_evidence
        (
            "3_ambiguous_clock_propagation",
            CommitmentEvent(
                commitment_id="cmt_1002_ambiguous",
                delegation=broker_c_ambiguous,
                committed_at_iso="2026-12-26T10:02:00Z",
                escrow_amount_wei=250_000_000_000_000_000,
            ),
            SettlementEvent(
                settlement_id="stl_1003_ambiguous",
                commitment_id="cmt_1002_ambiguous",
                settled_at_iso="2026-12-26T10:03:00Z",
            ),
            [rev_broker_c],
        ),
        # Scenario 4: broker_a revoked at 10:02; unaffected sibling broker_b commits at 10:04 => compliant
        (
            "4_unaffected_sibling_delegation",
            CommitmentEvent(
                commitment_id="cmt_1004_sibling_b",
                delegation=broker_b_sibling,
                committed_at_iso="2026-12-26T10:04:00Z",
                escrow_amount_wei=400_000_000_000_000_000,
            ),
            SettlementEvent(
                settlement_id="stl_1005_sibling_b",
                commitment_id="cmt_1004_sibling_b",
                settled_at_iso="2026-12-26T10:05:00Z",
            ),
            [rev_broker_a],
        ),
    ]
