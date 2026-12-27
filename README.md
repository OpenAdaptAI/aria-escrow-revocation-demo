# UK ARIA Scaling Trust: Arena Escrow Revocation and TLA+ Demo

Dual-licensed `MIT OR Apache-2.0` self-contained formal + cryptographic prototype addressing the real Arena spec gap: rented/sold Ethereum testnet slot keys lack a key-revocation mechanism that safely distinguishes valid late settlements from post-revocation abuse and tampered evidence records.

## The `10:01 commit / 10:02 revoke / 10:03 settle` Protocol (`Delta = 5s`)

Under a bounded revocation propagation and clock-uncertainty window of `Delta = 5` seconds (matching our UK ARIA Track 2.2 Partner Brief and full proposal), settlement finality requires `settle > commit + Delta` so that no concurrent in-flight revocation within `Delta` can invalidate an already-issued `"compliant"` verdict. The verifier emits all four signed Report verdict classes:

1. **`commit + Delta < revoke` (untampered) -> `compliant`**: Commitment strictly preceded revocation; late settlement at `10:03` remains valid (`1_valid_late_settlement`).
2. **`commit > revoke + Delta` (untampered) -> `violation`**: Unauthorised post-revocation commitment, e.g. `10:02 revoke / 10:04 commit / 10:05 settle` (`2_unauthorized_post_revocation`).
3. **`|commit - revoke| <= Delta` (or premature settlement `settle <= commit + Delta`) -> `unresolved`**: Ambiguous ordering inside the 5-second propagation window, e.g. `10:02:00 commit / 10:02:03 revoke / 10:03:00 settle`; **fail-closed (never falsely `compliant`)** (`3_ambiguous_clock_propagation`).
4. **Sibling isolation -> `compliant`**: Revoking `delegator_alpha:slot_key_broker_a:epoch-1` does not invalidate unaffected sibling `delegator_alpha:slot_key_broker_b:epoch-1` (`4_unaffected_sibling_delegation`).
5. **Corrupted commitment hash or invalid Ed25519 signature -> `tampered`**: Evidence-integrity failure takes precedence over timestamp ordering so tampered records can never be marked `compliant` (`5_tampered_evidence_record`).

## Contents

- [`spec/DelegatedEscrowRevocation.tla`](spec/DelegatedEscrowRevocation.tla) & [`spec/DelegatedEscrowRevocation.cfg`](spec/DelegatedEscrowRevocation.cfg): TLC-compatible TLA+ safety specification defining `TypeOK`, `TamperedAlwaysDetected`, `NoPostRevocationCompliant`, `PostRevocationViolationSound`, `ValidLateSettlementPreserved`, and `SiblingIsolation` (using string-only verdict values `"NONE"`, `"compliant"`, `"violation"`, `"tampered"`, `"unresolved"` and integer `NO_TIME = -1` for timestamps; 1 discrete model tick corresponds to the 5-second runtime bound).
- [`model_checker.py`](model_checker.py): Exhaustive Python BFS state-space mirror of `spec/DelegatedEscrowRevocation.tla` that explores every reachable state and verifies all six invariants in CI (where `tlc` is not installed, while keeping the `.tla` and `.cfg` files directly TLC-compatible for independent TLC verification).
- [`verifier.py`](verifier.py): Read-only settlement verifier (`Delta = 5.0`s) evaluating all 5 canonical Arena scenarios and emitting **Ed25519-signed** compact JSON Report verdicts across all 4 verdict classes (`compliant`, `violation`, `tampered`, `unresolved`).
- [`counterparty_consumer.py`](counterparty_consumer.py): Downstream Arena counterparty agent that verifies Ed25519 Report signatures, automatically blocks revoked violators (`BLOCK_REVOKED`) and tampered evidence records (`BLOCK_TAMPERED`), holds ambiguous cases fail-closed (`HOLD_UNRESOLVED`), and continues transacting with unaffected siblings (`ALLOW`).

## Quickstart

```bash
pip install cryptography pytest
pytest -v
python3 model_checker.py
python3 run_demo.py
```

Running `python3 run_demo.py` writes the exhaustive Python BFS state-space mirror summary, all 5 Ed25519-signed verdicts, and downstream counterparty policy decisions to `results/demo_verdicts.json`.
