"""Off-chain store: encrypted, correctable patient data with per-patient keys.

The per-patient key table stands in for AWS KMS. Destroying a patient's key makes
their ciphertext permanently unreadable (cryptographic erasure).
"""
import json

from cryptography.fernet import Fernet, InvalidToken


class KeyDestroyed(Exception):
    pass


class OffChainStore:
    def __init__(self):
        self.events = {}        # event_id -> consent event (off-chain copy)
        self._ciphertext = {}   # patient_id -> encrypted profile
        self._keys = {}         # patient_id -> key (KMS stand-in)
        self._destroyed = set()

    def register(self, patient_id, profile: dict):
        self._keys[patient_id] = Fernet.generate_key()
        self._write(patient_id, profile)

    def _write(self, patient_id, profile):
        self._ciphertext[patient_id] = Fernet(self._keys[patient_id]).encrypt(json.dumps(profile).encode())

    def exists(self, patient_id):
        return patient_id in self._ciphertext

    def is_erased(self, patient_id):
        return patient_id in self._destroyed

    def read_profile(self, patient_id) -> dict:
        if patient_id in self._destroyed:
            raise KeyDestroyed(f"Key for {patient_id} was destroyed; data is unrecoverable")
        try:
            return json.loads(Fernet(self._keys[patient_id]).decrypt(self._ciphertext[patient_id]))
        except (KeyError, InvalidToken):
            raise KeyDestroyed(f"No readable data for {patient_id}")

    def update_profile(self, patient_id, field, value):
        profile = self.read_profile(patient_id)
        if field not in profile:
            raise ValueError(f"Unknown profile field '{field}'")
        profile[field] = value
        self._write(patient_id, profile)

    def destroy_key(self, patient_id):
        self._keys.pop(patient_id, None)
        self._destroyed.add(patient_id)
