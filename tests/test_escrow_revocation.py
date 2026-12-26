"""Pytest suite for ARIA Scaling Trust delegated escrow revocation & TLA+ demo."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from counterparty_consumer import ArenaCounterpartyAgent, SignatureVerificationError
from model_checker import run_exhaustive_model_check
from run_demo import run_all
from verifier import (
    CommitmentEvent,
    DelegationKey,
    EscrowRevocationVerifier,
    ReportSigner,
    RevocationNotice,
    SettlementEvent,
    SignedReportVerdict,
    build_canonical_arena_scenarios,
    verify_signed_report,
)


def test_exhaustive_tla_state_space_model_check_zero_violations() -> None:
    spec_dir = Path(__file__).resolve().parent.parent / "spec"
    report = run_exhaustive_model_check(spec_dir=spec_dir)
    assert report.passed is True
    assert report.invariant_violations == []
    assert report.reachable_states > 1000
    # Verify non-vacuity: every key Arena protocol regime is actually reached.
    assert report.witness_counts["valid_late_settlement_states"] > 0
    assert report.witness_counts["post_revocation_violation_states"] > 0
    assert report.witness_counts["ambiguous_window_insufficient_evidence_states"] > 0
    assert report.witness_counts["sibling_isolated_compliant_states"] > 0


def test_four_canonical_arena_scenarios_and_ed25519_signatures() -> None:
    signer = ReportSigner()
    assert signer.algorithm == "Ed25519"
    verifier = EscrowRevocationVerifier(propagation_delta_seconds=30.0, signer=signer)

    expected = {
        "1_valid_late_settlement": "compliant",
        "2_unauthorized_post_revocation": "violation",
        "3_ambiguous_clock_propagation": "insufficient_evidence",
        "4_unaffected_sibling_delegation": "compliant",
    }

    seen = {}
    for scenario_id, commitment, settlement, revocations in build_canonical_arena_scenarios():
        signed = verifier.evaluate(scenario_id, commitment, settlement, revocations)
        assert verify_signed_report(signed, expected_pubkey_hex=signer.pubkey_hex) is True
        seen[scenario_id] = signed.report["verdict"]

    assert seen == expected


def test_exact_delta_boundary_is_fail_closed_never_compliant() -> None:
    verifier = EscrowRevocationVerifier(propagation_delta_seconds=30.0)
    key = DelegationKey("p_edge", "k_edge", epoch=1)
    rev = RevocationNotice("r1", key, "2026-12-26T10:02:00Z", "boundary test")

    # Exactly 30s before revocation (commit + Delta == revoke) => insufficient_evidence
    c_exact_before = CommitmentEvent("c1", key, "2026-12-26T10:01:30Z", 100)
    s1 = SettlementEvent("s1", "c1", "2026-12-26T10:03:00Z")
    assert verifier.evaluate("edge_before", c_exact_before, s1, [rev]).report["verdict"] == "insufficient_evidence"

    # 31s before revocation (commit + Delta < revoke) => compliant
    c_strict_before = CommitmentEvent("c2", key, "2026-12-26T10:01:29Z", 100)
    s2 = SettlementEvent("s2", "c2", "2026-12-26T10:03:00Z")
    assert verifier.evaluate("strict_before", c_strict_before, s2, [rev]).report["verdict"] == "compliant"

    # Exactly 30s after revocation (commit == revoke + Delta) => insufficient_evidence
    c_exact_after = CommitmentEvent("c3", key, "2026-12-26T10:02:30Z", 100)
    s3 = SettlementEvent("s3", "c3", "2026-12-26T10:03:00Z")
    assert verifier.evaluate("edge_after", c_exact_after, s3, [rev]).report["verdict"] == "insufficient_evidence"

    # 31s after revocation (commit > revoke + Delta) => violation
    c_strict_after = CommitmentEvent("c4", key, "2026-12-26T10:02:31Z", 100)
    s4 = SettlementEvent("s4", "c4", "2026-12-26T10:03:00Z")
    assert verifier.evaluate("strict_after", c_strict_after, s4, [rev]).report["verdict"] == "violation"

    # Premature settlement before propagation horizon closes (no revocation yet, settle - commit <= Delta)
    c_premature = CommitmentEvent("c5", key, "2026-12-26T10:01:00Z", 100)
    s_premature = SettlementEvent("s5", "c5", "2026-12-26T10:01:20Z")
    assert verifier.evaluate("premature_settle", c_premature, s_premature, []).report["verdict"] == "insufficient_evidence"


def test_counterparty_blocks_revoked_and_allows_sibling_and_rejects_tampering() -> None:
    signer = ReportSigner()
    verifier = EscrowRevocationVerifier(propagation_delta_seconds=30.0, signer=signer)
    agent = ArenaCounterpartyAgent(trusted_verifier_pubkey_hex=signer.pubkey_hex)

    signed_reports = [
        verifier.evaluate(sid, c, s, r)
        for sid, c, s, r in build_canonical_arena_scenarios()
    ]

    for sr in signed_reports:
        agent.ingest_verdict(sr)

    # Revoked violator broker_a is automatically blocked.
    dec_a = agent.evaluate_new_transaction("delegator_alpha:slot_key_broker_a:epoch-1")
    assert dec_a.decision == "BLOCK_REVOKED"

    # Ambiguous propagation broker_c is held fail-closed.
    dec_c = agent.evaluate_new_transaction("delegator_beta:slot_key_broker_c:epoch-1")
    assert dec_c.decision == "HOLD_INSUFFICIENT_EVIDENCE"

    # Unaffected sibling broker_b continues uninterrupted!
    dec_b = agent.evaluate_new_transaction("delegator_alpha:slot_key_broker_b:epoch-1")
    assert dec_b.decision == "ALLOW"

    # Tampering with a signed report's verdict must be cryptographically rejected.
    tampered_report = copy.deepcopy(signed_reports[1].report)
    tampered_report["verdict"] = "compliant"
    forged = SignedReportVerdict(
        report=tampered_report,
        signature_alg=signed_reports[1].signature_alg,
        signer_pubkey_hex=signed_reports[1].signer_pubkey_hex,
        payload_sha256=signed_reports[1].payload_sha256,
        signature_hex=signed_reports[1].signature_hex,
    )
    assert verify_signed_report(forged, expected_pubkey_hex=signer.pubkey_hex) is False
    with pytest.raises(SignatureVerificationError):
        agent.ingest_verdict(forged)


def test_end_to_end_demo_output_json(tmp_path: Path) -> None:
    out_file = tmp_path / "demo_verdicts.json"
    artifact = run_all(output_path=out_file)
    assert out_file.exists()
    loaded = json.loads(out_file.read_text(encoding="utf-8"))
    assert loaded == artifact
    assert loaded["formal_verification"]["passed"] is True
    assert loaded["formal_verification"]["invariant_violations"] == []
    assert len(loaded["canonical_scenarios"]) == 4
