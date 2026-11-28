# HealthChain – Consent Tamper-Detection Prototype

A Python prototype of the integrity layer for a DPDP Act 2023 consent-management design for hospitals.
Consent records stay in an off-chain database; only the **Merkle root** (built from SHA-256 hashes) would be anchored on a permissioned ledger. Any later change to a record fails Merkle-proof verification.

> Rebuilt reference implementation. Uses **synthetic data only**. No real patient data.

## Run
```
python merkle_consent.py
```
Requires Python 3.8+ and no external packages.

## What it does
1. Generates 10,000 synthetic consent events.
2. Hashes each (SHA-256) and builds a Merkle tree; the root is the anchored value.
3. Tampers with 500 random records.
4. Verifies every record against its Merkle proof and reports detections and false positives.

## Result (from running the script)
See output of `python merkle_consent.py` (seeded, so reproducible).

## Not included (future work)
Hyperledger chaincode, hospital portal and audit dashboard.
