"""HealthChain prototype: tamper detection for consent records using SHA-256 + Merkle proofs.
Uses SYNTHETIC data only. Run: python merkle_consent.py
"""
import hashlib, json, random

def h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

def leaf(event: dict) -> bytes:
    return h(json.dumps(event, sort_keys=True).encode())

def build_tree(leaves):
    levels = [leaves]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        if len(cur) % 2:
            cur = cur + [cur[-1]]
        levels.append([h(cur[i] + cur[i + 1]) for i in range(0, len(cur), 2)])
    return levels

def get_proof(levels, idx):
    proof = []
    for level in levels[:-1]:
        if len(level) % 2:
            level = level + [level[-1]]
        sib = idx ^ 1
        proof.append((level[sib], sib < idx))
        idx //= 2
    return proof

def verify(event, proof, root):
    node = leaf(event)
    for sibling, sibling_is_left in proof:
        node = h(sibling + node) if sibling_is_left else h(node + sibling)
    return node == root

def synthetic_events(n, seed=42):
    rnd = random.Random(seed)
    purposes = ["treatment", "billing", "research", "insurance"]
    return [{"consent_id": i, "patient_ref": f"P{rnd.randrange(10**6):06d}",
             "purpose": rnd.choice(purposes), "granted": rnd.choice([True, False]),
             "timestamp": 1700000000 + i * 60} for i in range(n)]

if __name__ == "__main__":
    N, T = 10_000, 500
    events = synthetic_events(N)
    levels = build_tree([leaf(e) for e in events])
    root = levels[-1][0]                      # anchored value (the on-chain hash)
    proofs = [get_proof(levels, i) for i in range(N)]
    rnd = random.Random(7)
    tampered_idx = set(rnd.sample(range(N), T))
    stored = [dict(e) for e in events]
    for i in tampered_idx:
        stored[i]["granted"] = not stored[i]["granted"]   # simulate DB tampering
    detected = sum(not verify(stored[i], proofs[i], root) for i in tampered_idx)
    false_pos = sum(not verify(stored[i], proofs[i], root) for i in range(N) if i not in tampered_idx)
    print(f"Events: {N} | tampered: {T}")
    print(f"Detected: {detected}/{T} | false positives: {false_pos}")
