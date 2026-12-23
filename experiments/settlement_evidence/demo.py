"""Run the deterministic-shape, ephemeral-key settlement evidence demo."""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from .core import EvidenceLedger, ProviderSimulator, TrustRegistry, reconcile_payment

PAYMENT_REFERENCE = "demo-payment-2026-0001"
OCCURRED_AT = "2026-12-23T01:00:00Z"


def build_event(
    provider_id: str,
    event_id: str,
    event_type: str,
    amount_minor: int,
    sequence: int,
    transaction_reference: str,
) -> dict:
    return {
        "schema_version": 1,
        "provider_id": provider_id,
        "provider_event_id": event_id,
        "payment_reference": PAYMENT_REFERENCE,
        "event_type": event_type,
        "amount_minor": amount_minor,
        "currency": "INR",
        "occurred_at": OCCURRED_AT,
        "source_sequence": sequence,
        "transaction_reference": transaction_reference,
    }


def run_demo(scenario: str = "agreement") -> dict:
    psp = ProviderSimulator.create("demo-psp", "psp-ed25519-v1")
    bank = ProviderSimulator.create("demo-bank", "bank-ed25519-v1")

    trust = TrustRegistry()
    trust.register(psp.provider_id, psp.key_id, psp.public_key_bytes)
    trust.register(bank.provider_id, bank.key_id, bank.public_key_bytes)

    bank_event_type = "payment.settled"
    bank_amount = 125_000
    if scenario == "amount-mismatch":
        bank_amount += 100
    elif scenario == "conflict":
        bank_event_type = "payment.failed"
    elif scenario != "agreement":
        raise ValueError(f"unknown scenario: {scenario}")

    with tempfile.TemporaryDirectory(prefix="shadowchain-evidence-") as temp_dir:
        ledger = EvidenceLedger(Path(temp_dir) / "evidence.jsonl", trust)
        ledger.append(psp.sign_event(build_event(
            "demo-psp", "psp-event-0001", "payment.settled", 125_000, 1, "psp-tx-0001"
        )))
        ledger.append(bank.sign_event(build_event(
            "demo-bank", "bank-event-0001", bank_event_type, bank_amount, 1, "bank-ref-0001"
        )))
        return {
            "scenario": scenario,
            "ledger_verification": ledger.verify().to_dict(),
            "reconciliation": reconcile_payment(ledger, PAYMENT_REFERENCE),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--scenario",
        choices=("agreement", "amount-mismatch", "conflict"),
        default="agreement",
        help="synthetic case to exercise",
    )
    args = parser.parse_args()
    print(json.dumps(run_demo(args.scenario), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
