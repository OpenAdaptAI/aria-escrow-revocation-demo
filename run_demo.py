#!/usr/bin/env python3
"""Run the ARIA escrow revocation BFS state-space check, 5 Arena scenarios, and counterparty demo."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from counterparty_consumer import ArenaCounterpartyAgent
from model_checker import run_exhaustive_model_check
from verifier import (
    DEFAULT_PROPAGATION_DELTA_SECONDS,
    EscrowRevocationVerifier,
    ReportSigner,
    build_canonical_arena_scenarios,
)


def run_all(output_path: Path | None = None) -> dict:
    root = Path(__file__).resolve().parent
    spec_dir = root / "spec"

    # 1. Exhaustive Python BFS state-space mirror of spec/DelegatedEscrowRevocation.tla
    mc_report = run_exhaustive_model_check(spec_dir=spec_dir)

    # 2. Evaluate all 5 canonical Arena scenarios with deterministic Ed25519 demo key
    #    (fixed 32-byte demo seed for reproducible verifiable output in demo_verdicts.json).
    demo_seed = bytes.fromhex(
        "415249415f5343414c494e475f54525553545f455343524f575f44454d4f3031"
    )
    signer = ReportSigner(seed_bytes=demo_seed)
    verifier = EscrowRevocationVerifier(
        propagation_delta_seconds=DEFAULT_PROPAGATION_DELTA_SECONDS,
        signer=signer,
    )
    counterparty = ArenaCounterpartyAgent(trusted_verifier_pubkey_hex=signer.pubkey_hex)

    verdicts_out = []
    policy_updates = []
    for scenario_id, commitment, settlement, revocations in build_canonical_arena_scenarios():
        signed = verifier.evaluate(scenario_id, commitment, settlement, revocations)
        verdicts_out.append(signed.to_dict())
        policy_updates.append(counterparty.ingest_verdict(signed))

    # 3. Demonstrate downstream counterparty decisions on subsequent transaction proposals
    post_policy_decisions = [
        asdict(counterparty.evaluate_new_transaction("delegator_alpha:slot_key_broker_a:epoch-1")),
        asdict(counterparty.evaluate_new_transaction("delegator_beta:slot_key_broker_c:epoch-1")),
        asdict(counterparty.evaluate_new_transaction("delegator_alpha:slot_key_broker_b:epoch-1")),
        asdict(counterparty.evaluate_new_transaction("delegator_gamma:slot_key_broker_d:epoch-1")),
    ]

    artifact = {
        "protocol": "ARIA Scaling Trust Delegated Arena Escrow Revocation",
        "propagation_delta_seconds": DEFAULT_PROPAGATION_DELTA_SECONDS,
        "formal_verification": {
            "spec_file": "spec/DelegatedEscrowRevocation.tla",
            "cfg_file": "spec/DelegatedEscrowRevocation.cfg",
            "checker": "exhaustive_python_bfs_mirror",
            "passed": mc_report.passed,
            "reachable_states_checked": mc_report.reachable_states,
            "transitions_explored": mc_report.transitions_explored,
            "max_depth": mc_report.max_depth,
            "invariant_violations": mc_report.invariant_violations,
            "witness_counts": mc_report.witness_counts,
        },
        "verifier_signature_alg": signer.algorithm,
        "verifier_pubkey_hex": signer.pubkey_hex,
        "canonical_scenarios": verdicts_out,
        "counterparty_policy_updates": policy_updates,
        "counterparty_post_verdict_decisions": post_policy_decisions,
    }

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")

    return artifact


def main() -> None:
    root = Path(__file__).resolve().parent
    out_path = root / "results" / "demo_verdicts.json"
    artifact = run_all(output_path=out_path)
    fv = artifact["formal_verification"]
    print(
        f"Exhaustive Python BFS mirror ({fv['spec_file']}): "
        f"{fv['reachable_states_checked']} reachable states, "
        f"{fv['transitions_explored']} transitions, "
        f"{len(fv['invariant_violations'])} invariant violations"
    )
    for item in artifact["canonical_scenarios"]:
        r = item["report"]
        print(f"  [{r['scenario_id']}] -> {r['verdict']} ({item['signature_alg']} signed)")
    for dec in artifact["counterparty_post_verdict_decisions"]:
        print(f"  Counterparty({dec['delegation_id']}) -> {dec['decision']}")
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
