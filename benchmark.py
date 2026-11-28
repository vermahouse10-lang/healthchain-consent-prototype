"""Algorithmic simulation of the cryptographic core on synthetic data.

Run:  python benchmark.py
Every number below is measured on YOUR machine at run time; nothing is hard-coded.
"""
import json
import random
import statistics
import time

from healthchain.crypto import event_hash, merkle_levels, merkle_proof, verify_proof
from healthchain.ledger import Ledger


def synthetic_events(n, seed=42):
    rnd = random.Random(seed)
    purposes = ["treatment", "insurance", "anonymised_research", "emergency_care"]
    return [{"eventId": f"EVT-{i:05d}", "eventType": "CONSENT_GRANTED",
             "patientId": f"PAT-{rnd.randrange(1, 2000):04d}", "organisationId": "HOSP-001",
             "dataCategory": rnd.choice(["lab_reports", "prescriptions", "imaging"]),
             "purposeCode": rnd.choice(purposes), "consentType": "explicit",
             "timestamp": f"2026-01-{1 + i % 28:02d}T10:00:00+00:00", "expiryDate": "2027-01-01"}
            for i in range(n)]


def run(n=10_000, block_size=50, tamper=500, samples=200, seed=7):
    events = synthetic_events(n)
    store = {e["eventId"]: dict(e) for e in events}

    t0 = time.perf_counter()
    hashes = [event_hash(e) for e in events]
    hash_us = (time.perf_counter() - t0) / n * 1e6

    ledger = Ledger(block_size)
    for e, h in zip(events, hashes):
        ledger.append(e["eventId"], h)
    ledger.seal()

    rnd = random.Random(seed)
    gen_ms, ver_ms, sizes = [], [], []
    for i in rnd.sample(range(n), samples):
        b, pos = ledger._locator[events[i]["eventId"]]
        block = ledger.blocks[b]
        t = time.perf_counter()
        proof = merkle_proof(merkle_levels(block["leafHashes"]), pos)
        gen_ms.append((time.perf_counter() - t) * 1e3)
        t = time.perf_counter()
        ok = verify_proof(hashes[i], proof, block["merkleRoot"])
        ver_ms.append((time.perf_counter() - t) * 1e3)
        assert ok
        sizes.append(len(proof))

    tampered = set(rnd.sample(range(n), tamper))
    for i in tampered:                                   # mutate records after anchoring
        rec = store[events[i]["eventId"]]
        rec["purposeCode"] = "treatment" if rec["purposeCode"] != "treatment" else "insurance"
    detected = false_pos = 0
    for i, e in enumerate(events):
        flagged = not ledger.verify_event(e["eventId"], store[e["eventId"]])
        if i in tampered:
            detected += flagged
        else:
            false_pos += flagged

    t = time.perf_counter()
    issues = ledger.verify_chain_structure()
    chain_ms = (time.perf_counter() - t) * 1e3
    assert not issues

    return {
        "events": n, "blocks": len(ledger.blocks), "events_per_block": block_size,
        "avg_sha256_time_per_event_us": round(hash_us, 2),
        "avg_merkle_proof_generation_ms": round(statistics.mean(gen_ms), 4),
        "avg_merkle_proof_verification_ms": round(statistics.mean(ver_ms), 4),
        "avg_merkle_proof_size_hashes": round(statistics.mean(sizes), 1),
        "tamper_detection": f"{detected}/{tamper}",
        "false_positives": f"{false_pos}/{n - tamper}",
        "full_chain_verification_ms": round(chain_ms, 2),
    }


if __name__ == "__main__":
    result = run()
    for k, v in result.items():
        print(f"{k:38s} {v}")
    with open("results.json", "w") as f:
        json.dump(result, f, indent=2)
    print("\nSaved to results.json")
