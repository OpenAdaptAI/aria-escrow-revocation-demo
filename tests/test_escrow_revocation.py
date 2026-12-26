"""Pytest suite for ARIA Scaling Trust delegated escrow revocation & BFS mirror demo."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from counterparty_consumer import ArenaCounterpartyAgent, SignatureVerificationError
from model_checker import run_exhaustive_model_check
from run_demo import run_all
from verifier import (
    DEFAULT_PROPAGATION_DELTA_SECONDS,
    CommitmentEvent,
    DelegationKey,
    EscrowRevocationVerifier,
    ReportSigner,
    RevocationNotice,
    SettlementEvent,
    SignedReportVerdict,
    build_canonical_arena_scenarios,
    sign_commitment,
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
    assert report.witness_counts["ambiguous_window_unresolved_states"] > 0
    assert report.witness_counts["tampered_evidence_detected_states"] > 0
    assert report.witness_counts["sibling_isolated_compliant_states"] > 0


def test_model_checker_cli_prints_stdout_summary() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    proc = subprocess.run(
        [sys.executable, str(repo_root / "model_checker.py")],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "PASS" in proc.stdout
    assert "reachable states" in proc.stdout
    assert "Violations: 0" in proc.stdout


def test_five_canonical_arena_scenarios_and_ed25519_signatures() -> None:
    signer = ReportSigner()
    assert signer.algorithm == "Ed25519"
    assert DEFAULT_PROPAGATION_DELTA_SECONDS == 5.0
    verifier = EscrowRevocationVerifier(propagation_delta_seconds=5.0, signer=signer)

    expected = {
        "1_valid_late_settlement": "compliant",
        "2_unauthorized_post_revocation": "violation",
        "3_ambiguous_clock_propagation": "unresolved",
        "4_unaffected_sibling_delegation": "compliant",
        "5_tampered_evidence_record": "tampered",
    }

    seen = {}
    for scenario_id, commitment, settlement, revocations in build_canonical_arena_scenarios():
        signed = verifier.evaluate(scenario_id, commitment, settlement, revocations)
        assert verify_signed_report(signed, expected_pubkey_hex=signer.pubkey_hex) is True
        assert signed.report["timestamps"]["propagation_delta_seconds"] == 5.0
        seen[scenario_id] = signed.report["verdict"]

    assert seen == expected


def test_exact_delta_5s_boundary_is_fail_closed_never_compliant() -> None:
    verifier = EscrowRevocationVerifier(propagation_delta_seconds=5.0)
    key = DelegationKey("p_edge", "k_edge", epoch=1)
    rev = RevocationNotice("r1", key, "2026-12-26T10:02:00Z", "boundary test")

    # Exactly 5s before revocation (commit + Delta == revoke) => unresolved
    c_exact_before = CommitmentEvent("c1", key, "2026-12-26T10:01:55Z", 100)
    s1 = SettlementEvent("s1", "c1", "2026-12-26T10:03:00Z")
    assert verifier.evaluate("edge_before", c_exact_before, s1, [rev]).report["verdict"] == "unresolved"

    # 6s before revocation (commit + Delta < revoke) => compliant
    c_strict_before = CommitmentEvent("c2", key, "2026-12-26T10:01:54Z", 100)
    s2 = SettlementEvent("s2", "c2", "2026-12-26T10:03:00Z")
    assert verifier.evaluate("strict_before", c_strict_before, s2, [rev]).report["verdict"] == "compliant"

    # Exactly 5s after revocation (commit == revoke + Delta) => unresolved
    c_exact_after = CommitmentEvent("c3", key, "2026-12-26T10:02:05Z", 100)
    s3 = SettlementEvent("s3", "c3", "2026-12-26T10:03:00Z")
    assert verifier.evaluate("edge_after", c_exact_after, s3, [rev]).report["verdict"] == "unresolved"

    # 6s after revocation (commit > revoke + Delta) => violation
    c_strict_after = CommitmentEvent("c4", key, "2026-12-26T10:02:06Z", 100)
    s4 = SettlementEvent("s4", "c4", "2026-12-26T10:03:00Z")
    assert verifier.evaluate("strict_after", c_strict_after, s4, [rev]).report["verdict"] == "violation"

    # Premature settlement before 5s propagation horizon closes (settle - commit = 3s <= 5s)
    c_premature = CommitmentEvent("c5", key, "2026-12-26T10:01:00Z", 100)
    s_premature = SettlementEvent("s5", "c5", "2026-12-26T10:01:03Z")
    assert verifier.evaluate("premature_settle", c_premature, s_premature, []).report["verdict"] == "unresolved"


def test_tampered_hash_or_invalid_ed25519_signature_emits_tampered_verdict() -> None:
    commitment_signer = ReportSigner()
    verifier = EscrowRevocationVerifier(propagation_delta_seconds=5.0)
    key = DelegationKey("p_tamp", "k_tamp", epoch=1)
    rev = RevocationNotice("r_tamp", key, "2026-12-26T10:02:00Z", "post-commit revoke")
    base = sign_commitment(
        CommitmentEvent("c_tamp", key, "2026-12-26T10:01:00Z", 500),
        commitment_signer,
    )
    settle = SettlementEvent("s_tamp", "c_tamp", "2026-12-26T10:03:00Z")

    # Sanity check: unmodified signed commitment is compliant.
    assert verifier.evaluate("clean", base, settle, [rev]).report["verdict"] == "compliant"

    # Corrupted payload SHA-256 hash alone => tampered.
    bad_hash = replace(base, payload_sha256="0" * 64)
    res_hash = verifier.evaluate("bad_hash", bad_hash, settle, [rev])
    assert res_hash.report["verdict"] == "tampered"
    assert res_hash.report["integrity_check"] == "failed"

    # Invalid Ed25519 signature alone (valid hash) => tampered.
    bad_sig = replace(base, commitment_sig_hex="ff" * 64)
    res_sig = verifier.evaluate("bad_sig", bad_sig, settle, [rev])
    assert res_sig.report["verdict"] == "tampered"
    assert res_sig.report["integrity_check"] == "failed"


def test_counterparty_blocks_revoked_and_tampered_and_allows_sibling() -> None:
    signer = ReportSigner()
    verifier = EscrowRevocationVerifier(propagation_delta_seconds=5.0, signer=signer)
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
    assert dec_c.decision == "HOLD_UNRESOLVED"

    # Unaffected sibling broker_b continues uninterrupted.
    dec_b = agent.evaluate_new_transaction("delegator_alpha:slot_key_broker_b:epoch-1")
    assert dec_b.decision == "ALLOW"

    # Tampered evidence broker_d is immediately blocked with BLOCK_TAMPERED.
    dec_d = agent.evaluate_new_transaction("delegator_gamma:slot_key_broker_d:epoch-1")
    assert dec_d.decision == "BLOCK_TAMPERED"

    # Forging a signed report's verdict must be cryptographically rejected.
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
    assert loaded["propagation_delta_seconds"] == 5.0
    assert loaded["formal_verification"]["passed"] is True
    assert loaded["formal_verification"]["invariant_violations"] == []
    assert len(loaded["canonical_scenarios"]) == 5
    verdicts = {item["report"]["verdict"] for item in loaded["canonical_scenarios"]}
    assert verdicts == {"compliant", "violation", "tampered", "unresolved"}
    decisions = {
        d["delegation_id"]: d["decision"]
        for d in loaded["counterparty_post_verdict_decisions"]
    }
    assert decisions["delegator_gamma:slot_key_broker_d:epoch-1"] == "BLOCK_TAMPERED"
