# UK ARIA Scaling Trust: Arena Escrow Revocation and TLA+ Demo

Dual-licensed `MIT OR Apache-2.0` self-contained formal + cryptographic prototype addressing the real Arena spec gap: rented/sold Ethereum testnet slot keys lack a key-revocation mechanism that safely distinguishes valid late settlements from post-revocation abuse.

## The `10:01 commit / 10:02 revoke / 10:03 settle` Protocol

Under bounded revocation propagation and clock uncertainty `Delta`, settlement finality requires `settle > commit + Delta` so that no concurrent in-flight revocation within `Delta` can invalidate an already-issued `"compliant"` verdict (a safety requirement verified directly by the TLA+ model checker):
1. **`commit + Delta < revoke` -> `compliant`**: Commitment strictly preceded revocation; late settlement at `10:03` remains valid.
2. **`commit > revoke + Delta` -> `violation`**: Unauthorised post-revocation commitment (e.g. `10:02 revoke / 10:04 commit / 10:05 settle`).
3. **`|commit - revoke| <= Delta` (or premature settlement `settle <= commit + Delta`) -> `insufficient_evidence`**: Ambiguous ordering inside the propagation window; **fail-closed (never falsely `compliant`)**.
4. **Sibling isolation**: Revoking `delegator_alpha:slot_key_broker_a:epoch-1` does not invalidate sibling `delegator_alpha:slot_key_broker_b:epoch-1`.

## Contents

- [`spec/DelegatedEscrowRevocation.tla`](spec/DelegatedEscrowRevocation.tla) & [`spec/DelegatedEscrowRevocation.cfg`](spec/DelegatedEscrowRevocation.cfg): Formal TLA+ specification proving `NoPostRevocationCompliant`, `PostRevocationViolationSound`, `ValidLateSettlementPreserved`, and `SiblingIsolation`.
- [`model_checker.py`](model_checker.py): Exhaustive BFS state-space verifier implementing the exact `DelegatedEscrowRevocation` transition system and invariants (used cleanly when `tlc` is not installed locally, while keeping the `.tla` / `.cfg` files directly TLC-compatible).
- [`verifier.py`](verifier.py): Read-only settlement verifier evaluating the 4 canonical Arena scenarios and emitting **Ed25519-signed** compact JSON Report verdicts.
- [`counterparty_consumer.py`](counterparty_consumer.py): Downstream Arena counterparty agent that verifies Ed25519 Report signatures, automatically blocks the revoked violator key (`BLOCK_REVOKED`), holds ambiguous cases fail-closed (`HOLD_INSUFFICIENT_EVIDENCE`), and continues transacting with the unaffected sibling (`ALLOW`).

## Quickstart

```bash
pip install cryptography pytest
pytest -v
python3 model_checker.py
python3 run_demo.py
```

Running `python3 run_demo.py` writes the formal model-check summary, all 4 Ed25519-signed verdicts, and downstream counterparty decisions to `results/demo_verdicts.json`.
