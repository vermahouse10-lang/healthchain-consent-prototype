import unittest
from datetime import date, timedelta

from healthchain.chaincode import ChaincodeError
from healthchain.crypto import event_hash, merkle_levels, merkle_proof, merkle_root, verify_proof
from healthchain.service import HealthChain, HealthChainError
from healthchain.store import KeyDestroyed
import benchmark


class CryptoTests(unittest.TestCase):
    def test_proofs_verify_for_every_tree_size(self):
        for n in (1, 2, 3, 7, 49, 50, 64):          # includes odd sizes (49 leaves)
            leaves = [event_hash({"i": i}) for i in range(n)]
            levels, root = merkle_levels(leaves), merkle_root(leaves)
            for i in range(n):
                self.assertTrue(verify_proof(leaves[i], merkle_proof(levels, i), root), (n, i))

    def test_wrong_leaf_fails(self):
        leaves = [event_hash({"i": i}) for i in range(10)]
        proof = merkle_proof(merkle_levels(leaves), 3)
        self.assertFalse(verify_proof(event_hash({"i": 999}), proof, merkle_root(leaves)))


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.hc = HealthChain(block_size=1)
        self.hc.register_patient("P1", {"name": "Test Patient", "age": 30})

    def test_grant_revoke_flow(self):
        g = self.hc.grant_consent("P1", "lab_reports", "treatment")
        self.assertEqual(len(self.hc.active_consents("P1")), 1)
        self.hc.revoke_consent(g["eventId"])
        self.assertEqual(self.hc.active_consents("P1"), [])
        with self.assertRaises(HealthChainError):
            self.hc.revoke_consent(g["eventId"])

    def test_chaincode_rejects_bad_purpose(self):
        with self.assertRaises(ChaincodeError):
            self.hc.grant_consent("P1", "lab_reports", "marketing")

    def test_chaincode_rejects_missing_field(self):
        with self.assertRaises(ChaincodeError):
            self.hc.grant_consent("P1", "", "treatment")

    def test_correction_is_a_new_event_and_does_not_touch_the_original(self):
        g = self.hc.grant_consent("P1", "lab_reports", "treatment")
        before = dict(self.hc.store.events[g["eventId"]])
        self.hc.correct_record("P1", "name", "Zyxwvu Corrected")
        self.assertEqual(self.hc.store.read_profile("P1")["name"], "Zyxwvu Corrected")
        self.assertEqual(self.hc.store.events[g["eventId"]], before)
        self.assertEqual(self.hc.audit()["status"], "SECURE")
        self.assertNotIn("Zyxwvu", str(self.hc.ledger.blocks))   # values never go on the ledger
        self.assertNotIn("Zyxwvu", str(list(self.hc.store.events.values())))

    def test_erasure_destroys_key_and_keeps_ledger_valid(self):
        self.hc.grant_consent("P1", "lab_reports", "treatment")
        self.hc.erase_patient("P1")
        with self.assertRaises(KeyDestroyed):
            self.hc.store.read_profile("P1")
        self.assertEqual(self.hc.active_consents("P1"), [])
        self.assertEqual(self.hc.audit()["status"], "SECURE")

    def test_tamper_is_detected(self):
        g = self.hc.grant_consent("P1", "lab_reports", "treatment")
        self.hc.grant_consent("P1", "imaging", "treatment")
        self.assertEqual(self.hc.audit()["status"], "SECURE")
        self.hc.simulate_tamper(g["eventId"])
        report = self.hc.audit()
        self.assertEqual(report["status"], "TAMPERED")
        self.assertEqual(report["issues"][0]["eventId"], g["eventId"])

    def test_ledger_tamper_is_detected(self):
        self.hc.grant_consent("P1", "lab_reports", "treatment")
        self.hc.grant_consent("P1", "imaging", "treatment")
        self.hc.ledger.blocks[0]["leafHashes"][0] = "00" * 32
        self.assertEqual(self.hc.audit()["status"], "TAMPERED")

    def test_expiring_consents_are_flagged_not_deleted(self):
        self.hc.grant_consent("P1", "lab_reports", "treatment", expiry_days=10)
        self.assertEqual(len(self.hc.expiring(30)), 1)
        self.assertEqual(len(self.hc.active_consents("P1")), 1)


class BenchmarkTests(unittest.TestCase):
    def test_small_benchmark_detects_everything(self):
        r = benchmark.run(n=1000, block_size=50, tamper=50, samples=20)
        self.assertEqual(r["tamper_detection"], "50/50")
        self.assertEqual(r["false_positives"], "0/950")


if __name__ == "__main__":
    unittest.main()
