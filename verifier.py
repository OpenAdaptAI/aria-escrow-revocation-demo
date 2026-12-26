"""Read-only Arena delegated-key settlement verifier with Ed25519 signed Report verdicts.

Directly implements the 10:01 commit / 10:02 revoke / 10:03 settle protocol for
delegated Ethereum testnet slot keys under bounded propagation uncertainty Delta = 5s,
emitting all 4 ARIA Report verdict classes:
  - `compliant`
  - `violation`
  - `tampered`
  - `unresolved`
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import asdict, dataclass, replace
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

DEFAULT_PROPAGATION_DELTA_SECONDS = 5.0
Verdict = Literal["compliant", "violation", "tampered", "unresolved"]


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
    payload_sha256: str | None = None
    commitment_sig_hex: str | None = None
    commitment_pubkey_hex: str | None = None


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


def commitment_canonical_bytes(commitment: CommitmentEvent) -> bytes:
    """Deterministic canonical JSON bytes over core commitment evidence fields."""
    return canonical_json_bytes(
        {
            "commitment_id": commitment.commitment_id,
            "delegation_id": commitment.delegation.delegation_id,
            "committed_at_iso": commitment.committed_at_iso,
            "escrow_amount_wei": commitment.escrow_amount_wei,
        }
    )


def commitment_payload_sha256(commitment: CommitmentEvent) -> str:
    """Compute SHA-256 hex digest of a CommitmentEvent's canonical fields."""
    return hashlib.sha256(commitment_canonical_bytes(commitment)).hexdigest()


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

    def sign_bytes(self, data: bytes) -> str:
        """Return hex signature over raw bytes."""
        if self.algorithm == "Ed25519":
            return self._priv.sign(data).hex()
        return hmac.new(self._hmac_key, data, hashlib.sha256).hexdigest()  # pragma: no cover

    def sign(self, report: dict[str, Any]) -> SignedReportVerdict:
        canonical = canonical_json_bytes(report)
        digest = hashlib.sha256(canonical).hexdigest()
        sig = self.sign_bytes(canonical)
        return SignedReportVerdict(
            report=report,
            signature_alg=self.algorithm,
            signer_pubkey_hex=self.pubkey_hex,
            payload_sha256=digest,
            signature_hex=sig,
        )


def sign_commitment(commitment: CommitmentEvent, signer: ReportSigner) -> CommitmentEvent:
    """Attach canonical SHA-256 digest and Ed25519 signature to a CommitmentEvent."""
    canonical = commitment_canonical_bytes(commitment)
    digest = hashlib.sha256(canonical).hexdigest()
    sig_hex = signer.sign_bytes(canonical)
    return replace(
        commitment,
        payload_sha256=digest,
        commitment_sig_hex=sig_hex,
        commitment_pubkey_hex=signer.pubkey_hex,
    )


def verify_commitment_integrity(commitment: CommitmentEvent) -> tuple[bool, str]:
    """Verify commitment payload SHA-256 hash and Ed25519 signature when present."""
    canonical = commitment_canonical_bytes(commitment)
    expected_sha256 = hashlib.sha256(canonical).hexdigest()

    if commitment.payload_sha256 is not None and commitment.payload_sha256 != expected_sha256:
        return (
            False,
            "Tampered commitment evidence record: payload SHA-256 mismatch "
            f"(recorded={commitment.payload_sha256[:12]}..., "
            f"computed={expected_sha256[:12]}...).",
        )

    if commitment.commitment_sig_hex is not None or commitment.commitment_pubkey_hex is not None:
        if not commitment.commitment_sig_hex or not commitment.commitment_pubkey_hex:
            return (
                False,
                "Tampered commitment evidence record: incomplete Ed25519 signature metadata.",
            )
        if not _HAS_ED25519:  # pragma: no cover
            return (False, "Ed25519 verification unavailable in this environment.")
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(commitment.commitment_pubkey_hex))
            pub.verify(bytes.fromhex(commitment.commitment_sig_hex), canonical)
        except (ValueError, InvalidSignature):
            return (
                False,
                "Tampered commitment evidence record: invalid Ed25519 signature on commitment payload.",
            )

    return (True, "Commitment evidence integrity verified.")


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
        propagation_delta_seconds: float = DEFAULT_PROPAGATION_DELTA_SECONDS,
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
        """Evaluate a settlement against integrity checks and the revocation log."""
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
        earliest_rev: RevocationNotice | None = (
            min(matching_revocations, key=lambda r: parse_iso_seconds(r.revoked_at_iso))
            if matching_revocations
            else None
        )
        margin_seconds: float | None = (
            round(parse_iso_seconds(earliest_rev.revoked_at_iso) - commit_ts, 3)
            if earliest_rev is not None
            else None
        )

        # Step 1: Verify cryptographic evidence integrity before trusting timestamps.
        integrity_ok, integrity_detail = verify_commitment_integrity(commitment)
        if not integrity_ok:
            verdict: Verdict = "tampered"
            rationale = integrity_detail
        elif earliest_rev is None:
            if settle_ts <= commit_ts + self.delta_s:
                verdict = "unresolved"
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
            revoke_ts = parse_iso_seconds(earliest_rev.revoked_at_iso)
            assert margin_seconds is not None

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
                verdict = "unresolved"
                rationale = (
                    f"Ambiguous ordering within propagation/clock uncertainty window "
                    f"(|commit - revoke|={abs(margin_seconds):.1f}s <= Delta={self.delta_s:.1f}s); "
                    f"fail-closed (never falsely compliant)."
                )

        report: dict[str, Any] = {
            "schema_version": "aria.escrow-revocation.report.v1",
            "scenario_id": scenario_id,
            "verdict": verdict,
            "integrity_check": "passed" if integrity_ok else "failed",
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
    """Return the 5 canonical UK ARIA Arena revocation scenarios (Delta = 5s)."""
    # Fixed deterministic 32-byte demo key for signing Arena commitment evidence records.
    commitment_signer = ReportSigner(
        seed_bytes=bytes.fromhex(
            "415249415f434f4d4d49544d454e545f45564944454e43455f4b45595f303031"
        )
    )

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
    broker_d_tampered = DelegationKey(
        principal_id="delegator_gamma",
        delegate_key_id="slot_key_broker_d",
        epoch=1,
    )

    rev_broker_a = RevocationNotice(
        revocation_id="rev_1002_broker_a",
        delegation=broker_a,
        revoked_at_iso="2026-12-26T10:02:00Z",
        reason="Slot key lease terminated / suspected resale",
    )
    rev_broker_c = RevocationNotice(
        revocation_id="rev_100203_broker_c",
        delegation=broker_c_ambiguous,
        revoked_at_iso="2026-12-26T10:02:03Z",
        reason="Concurrent emergency revocation within 5s propagation window",
    )
    rev_broker_d = RevocationNotice(
        revocation_id="rev_1002_broker_d",
        delegation=broker_d_tampered,
        revoked_at_iso="2026-12-26T10:02:00Z",
        reason="Routine revocation after commitment window",
    )

    # Scenario 5 starts from a validly signed commitment at 10:01:00Z, then an
    # adversary alters escrow_amount_wei without valid re-signing (corrupting both
    # payload_sha256 and the Ed25519 commitment signature).
    signed_d_original = sign_commitment(
        CommitmentEvent(
            commitment_id="cmt_1001_tampered",
            delegation=broker_d_tampered,
            committed_at_iso="2026-12-26T10:01:00Z",
            escrow_amount_wei=500_000_000_000_000_000,
        ),
        commitment_signer,
    )
    tampered_d_commitment = replace(
        signed_d_original,
        escrow_amount_wei=9_500_000_000_000_000_000,
    )

    return [
        # Scenario 1: 10:01 commit -> 10:02 revoke -> 10:03 settle => compliant
        (
            "1_valid_late_settlement",
            sign_commitment(
                CommitmentEvent(
                    commitment_id="cmt_1001_valid_late",
                    delegation=broker_a,
                    committed_at_iso="2026-12-26T10:01:00Z",
                    escrow_amount_wei=500_000_000_000_000_000,
                ),
                commitment_signer,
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
            sign_commitment(
                CommitmentEvent(
                    commitment_id="cmt_1004_post_revoke",
                    delegation=broker_a,
                    committed_at_iso="2026-12-26T10:04:00Z",
                    escrow_amount_wei=750_000_000_000_000_000,
                ),
                commitment_signer,
            ),
            SettlementEvent(
                settlement_id="stl_1005_post_revoke",
                commitment_id="cmt_1004_post_revoke",
                settled_at_iso="2026-12-26T10:05:00Z",
            ),
            [rev_broker_a],
        ),
        # Scenario 3: 10:02:00 commit & 10:02:03 revoke (within Delta=5s) -> 10:03 settle => unresolved
        (
            "3_ambiguous_clock_propagation",
            sign_commitment(
                CommitmentEvent(
                    commitment_id="cmt_1002_ambiguous",
                    delegation=broker_c_ambiguous,
                    committed_at_iso="2026-12-26T10:02:00Z",
                    escrow_amount_wei=250_000_000_000_000_000,
                ),
                commitment_signer,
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
            sign_commitment(
                CommitmentEvent(
                    commitment_id="cmt_1004_sibling_b",
                    delegation=broker_b_sibling,
                    committed_at_iso="2026-12-26T10:04:00Z",
                    escrow_amount_wei=400_000_000_000_000_000,
                ),
                commitment_signer,
            ),
            SettlementEvent(
                settlement_id="stl_1005_sibling_b",
                commitment_id="cmt_1004_sibling_b",
                settled_at_iso="2026-12-26T10:05:00Z",
            ),
            [rev_broker_a],
        ),
        # Scenario 5: corrupted/tampered commitment hash & Ed25519 signature => tampered
        (
            "5_tampered_evidence_record",
            tampered_d_commitment,
            SettlementEvent(
                settlement_id="stl_1003_tampered",
                commitment_id="cmt_1001_tampered",
                settled_at_iso="2026-12-26T10:03:00Z",
            ),
            [rev_broker_d],
        ),
    ]
