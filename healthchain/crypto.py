"""SHA-256 event hashing and Merkle tree / proof helpers."""
import hashlib
import json


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def event_hash(event: dict) -> str:
    return sha256_hex(canonical(event))


def _pair(left_hex: str, right_hex: str) -> str:
    return sha256_hex(bytes.fromhex(left_hex) + bytes.fromhex(right_hex))


def merkle_levels(leaves):
    """Return every level of the tree, leaves first. Odd levels duplicate the last node."""
    if not leaves:
        return [[sha256_hex(b"")]]
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        if len(cur) % 2:
            cur = cur + [cur[-1]]
        levels.append([_pair(cur[i], cur[i + 1]) for i in range(0, len(cur), 2)])
    return levels


def merkle_root(leaves) -> str:
    return merkle_levels(leaves)[-1][0]


def merkle_proof(levels, index):
    """Sibling path for leaf `index`: list of (sibling_hash, sibling_is_left)."""
    proof = []
    for level in levels[:-1]:
        if len(level) % 2:
            level = level + [level[-1]]
        sibling = index ^ 1
        proof.append((level[sibling], sibling < index))
        index //= 2
    return proof


def verify_proof(leaf_hash: str, proof, root: str) -> bool:
    node = leaf_hash
    for sibling, sibling_is_left in proof:
        node = _pair(sibling, node) if sibling_is_left else _pair(node, sibling)
    return node == root
