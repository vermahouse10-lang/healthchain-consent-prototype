# HealthChain: DPDP Act 2023 Consent Management (Prototype)

Prototype for the research internship project **"Mutable Compliance on an Immutable Ledger: A Blockchain Architecture for DPDP Act 2023 Consent Management in Indian Hospitals"** (MIT Academy of Engineering, May–Aug 2026, guide: Dr. Prachi Rajarapollu).

**The idea:** a ledger is immutable, but the DPDP Act gives patients the right to correction and erasure. HealthChain keeps health data in a correctable, encrypted **off-chain** store and anchors only the **SHA-256 hash of each consent event** on an append-only ledger. Correction becomes a new event; erasure destroys the patient's encryption key (cryptographic erasure).

> **Scope, stated honestly.** This is a standalone software prototype of the cryptographic core, the consent lifecycle and a demo portal. It does **not** run on Hyperledger Fabric or AWS; those layers are the design in the report and are listed under Future work. Rules are enforced by a Python module that mimics chaincode, and the portal's roles are a demo (no real authentication). All data is synthetic.

## What is implemented
| Area | Where |
|---|---|
| SHA-256 event hashing, Merkle tree, Merkle proofs (odd-sized trees handled) | `healthchain/crypto.py` |
| Hash-chained, append-only ledger (block = Merkle root + link to previous block) | `healthchain/ledger.py` |
| Rules 1 to 3 (field completeness, approved purposes, expiry flagging) | `healthchain/chaincode.py` |
| Encrypted off-chain store, per-patient keys, key destruction | `healthchain/store.py` |
| Grant, revoke, correction (Rule 4), erasure (Rule 5), integrity audit | `healthchain/service.py` |
| Role-based demo portal with audit dashboard and "simulate hack" | `app.py`, `static/index.html` |
| Benchmark on 10,000 synthetic events (200 blocks × 50) | `benchmark.py` |
| Unit tests (11) | `tests/` |

## DPDP clause mapping (design intent)
| Clause | Mechanism in this prototype |
|---|---|
| Sec. 6(3) timestamped, complete consent | Rule 1 rejects events missing any of 7 fields |
| Sec. 6(4) withdraw consent | `CONSENT_REVOKED` event |
| Sec. 7 purpose limitation | Rule 2: approved-purpose list |
| Sec. 8(6) retention | Rule 3: expiring consents are flagged only; deletion needs hospital confirmation |
| Sec. 12(b) correction | Off-chain update plus new `CORRECTION_FULFILLED` event; original event untouched; no values on the ledger |
| Sec. 12(c) erasure | Per-patient key destroyed plus `ERASURE_FULFILLED` event |

This is a mapping of design intent, not a compliance certification.

## Run it
Python 3.9+.
```bash
pip install -r requirements.txt
python -m unittest discover -s tests   # 11 tests
python benchmark.py                    # measures on your machine, writes results.json
python app.py                          # portal at http://127.0.0.1:5000
```
Portal tour: **Patient** grants, revokes, corrects or erases (try purpose "marketing" and watch Rule 2 reject it). **Doctor** can open a record only while a treatment consent is active. **Auditor** clicks **Simulate hack** (changes an off-chain record behind the ledger's back), then **Verify integrity** to see it caught.

## Benchmark
`python benchmark.py` hashes 10,000 synthetic events, anchors them in 200 blocks of 50, mutates 500 records after anchoring, and checks all 10,000 with Merkle proofs. Timings depend on the machine. "Proof generation" includes rebuilding the block's tree levels.

Sample run (Linux container; your numbers will differ, so replace this with your own output):
```
tamper_detection                       500/500
false_positives                        0/9500
avg_merkle_proof_size_hashes           6
full_chain_verification_ms             10.4
```
This is a single-machine algorithmic simulation. It excludes network and consensus overhead, so it says nothing about Fabric throughput or latency.

## Limitations and future work
- No Hyperledger Fabric network or AWS serverless layer (Lambda, DynamoDB, KMS) yet.
- Key destruction needs a key-escrow and recovery risk review before real use.
- Draft DPDP Rules 2025 were not notified when the report was written, so retention and breach procedures are provisional.
- Roles in the demo are not real authentication.

Future work: Fabric test network with two peer organisations, AWS Free Tier deployment, real chaincode in JavaScript, per-event cost measurement.
