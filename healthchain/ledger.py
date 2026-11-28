"""Append-only, hash-chained ledger of event hashes (a stand-in for Hyperledger Fabric)."""
from datetime import datetime, timezone

from .crypto import (event_hash, merkle_levels, merkle_proof, merkle_root,
                     sha256_hex, verify_proof)

GENESIS = "0" * 64


def _block_hash(index, prev_hash, root, timestamp):
    return sha256_hex(f"{index}|{prev_hash}|{root}|{timestamp}".encode())


class Ledger:
    def __init__(self, block_size=50):
        self.block_size = block_size
        self.blocks = []
        self._pending = []
        self._locator = {}          # event_id -> (block_index, position)

    @property
    def transaction_count(self):
        return sum(len(b["eventIds"]) for b in self.blocks)

    def append(self, event_id, leaf_hash):
        self._pending.append((event_id, leaf_hash))
        if len(self._pending) >= self.block_size:
            self.seal()

    def seal(self):
        if not self._pending:
            return None
        ids = [p[0] for p in self._pending]
        leaves = [p[1] for p in self._pending]
        index = len(self.blocks)
        prev = self.blocks[-1]["blockHash"] if self.blocks else GENESIS
        root = merkle_root(leaves)
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        block = {"index": index, "prevHash": prev, "merkleRoot": root, "timestamp": ts,
                 "eventIds": ids, "leafHashes": leaves,
                 "blockHash": _block_hash(index, prev, root, ts)}
        self.blocks.append(block)
        for pos, eid in enumerate(ids):
            self._locator[eid] = (index, pos)
        self._pending = []
        return block

    def verify_chain_structure(self):
        """Recompute every block's Merkle root, block hash and hash-chain link."""
        issues, prev = [], GENESIS
        for b in self.blocks:
            if b["prevHash"] != prev:
                issues.append({"block": b["index"], "problem": "hash-chain link broken"})
            if merkle_root(b["leafHashes"]) != b["merkleRoot"]:
                issues.append({"block": b["index"], "problem": "Merkle root mismatch"})
            if _block_hash(b["index"], b["prevHash"], b["merkleRoot"], b["timestamp"]) != b["blockHash"]:
                issues.append({"block": b["index"], "problem": "block hash mismatch"})
            prev = b["blockHash"]
        return issues

    def verify_event(self, event_id, stored_event) -> bool:
        """Check an off-chain event against its block's Merkle root using a Merkle proof."""
        loc = self._locator.get(event_id)
        if loc is None:
            return False
        block = self.blocks[loc[0]]
        proof = merkle_proof(merkle_levels(block["leafHashes"]), loc[1])
        return verify_proof(event_hash(stored_event), proof, block["merkleRoot"])
