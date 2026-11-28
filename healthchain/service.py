"""HealthChain service: ties chaincode rules, off-chain store and ledger together."""
from datetime import date, datetime, timedelta, timezone

from . import chaincode
from .crypto import event_hash
from .ledger import Ledger
from .store import OffChainStore


class HealthChainError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


class HealthChain:
    def __init__(self, block_size=1, org="HOSP-001"):
        self.org = org
        self.ledger = Ledger(block_size)
        self.store = OffChainStore()
        self._counter = 0

    # ---- internals -------------------------------------------------------
    def _commit(self, event):
        chaincode.validate(event)                                  # Rules 1 and 2
        self.store.events[event["eventId"]] = event
        self.ledger.append(event["eventId"], event_hash(event))
        return event

    def _new_event(self, event_type, patient_id, **fields):
        self._counter += 1
        base = {"eventId": f"EVT-{self._counter:05d}", "eventType": event_type,
                "patientId": patient_id, "organisationId": self.org,
                "timestamp": _now().isoformat(), **fields}
        return base

    # ---- patients and consent --------------------------------------------
    def register_patient(self, patient_id, profile):
        self.store.register(patient_id, profile)

    def active_consents(self, patient_id, today=None):
        today = today or date.today()
        if self.store.is_erased(patient_id):
            return []
        active = {}
        for e in self.store.events.values():
            if e["patientId"] != patient_id:
                continue
            if e["eventType"] == "CONSENT_GRANTED":
                active[e["eventId"]] = e
            elif e["eventType"] == "CONSENT_REVOKED":
                active.pop(e["refEventId"], None)
        return [g for g in active.values() if date.fromisoformat(g["expiryDate"]) >= today]

    def grant_consent(self, patient_id, data_category, purpose, expiry_days=365,
                      consent_type="explicit"):
        if not self.store.exists(patient_id) or self.store.is_erased(patient_id):
            raise HealthChainError("Patient not found or erased")
        expiry = (_now() + timedelta(days=int(expiry_days))).date().isoformat()
        return self._commit(self._new_event(
            "CONSENT_GRANTED", patient_id, dataCategory=data_category,
            purposeCode=purpose, consentType=consent_type, expiryDate=expiry))

    def revoke_consent(self, event_id):                            # DPDP Sec. 6(4)
        grant = self.store.events.get(event_id)
        if not grant or grant["eventType"] != "CONSENT_GRANTED":
            raise HealthChainError("Consent grant not found")
        if grant["eventId"] not in {g["eventId"] for g in self.active_consents(grant["patientId"])}:
            raise HealthChainError("Consent is not active")
        return self._commit(self._new_event(
            "CONSENT_REVOKED", grant["patientId"], dataCategory=grant["dataCategory"],
            purposeCode=grant["purposeCode"], consentType="revocation",
            expiryDate=grant["expiryDate"], refEventId=event_id))

    def correct_record(self, patient_id, field, value):            # Rule 4
        if self.store.is_erased(patient_id):
            raise HealthChainError("Patient data has been erased")
        self.store.update_profile(patient_id, field, value)        # off-chain change
        return self._commit(self._new_event(                       # on-chain: hash of a NEW event
            "CORRECTION_FULFILLED", patient_id, dataCategory="demographics",
            purposeCode="treatment", consentType="data_principal_request",
            expiryDate="N/A", correctedField=field))               # field name only, never the value

    def erase_patient(self, patient_id):                           # Rule 5
        if self.store.is_erased(patient_id):
            raise HealthChainError("Already erased")
        if not self.store.exists(patient_id):
            raise HealthChainError("Patient not found")
        self.store.destroy_key(patient_id)
        return self._commit(self._new_event(
            "ERASURE_FULFILLED", patient_id, dataCategory="all",
            purposeCode="treatment", consentType="data_principal_request", expiryDate="N/A"))

    # ---- audit ------------------------------------------------------------
    def audit(self):
        issues = list(self.ledger.verify_chain_structure())
        for block in self.ledger.blocks:
            for eid in block["eventIds"]:
                stored = self.store.events.get(eid)
                if stored is None:
                    issues.append({"block": block["index"], "eventId": eid, "problem": "off-chain record missing"})
                elif not self.ledger.verify_event(eid, stored):
                    issues.append({"block": block["index"], "eventId": eid,
                                   "problem": "off-chain record does not match ledger hash"})
        return {"blocks": len(self.ledger.blocks), "transactions": self.ledger.transaction_count,
                "status": "SECURE" if not issues else "TAMPERED", "issues": issues}

    def simulate_tamper(self, event_id):
        """Demo only: change an off-chain record WITHOUT going through the chaincode."""
        ev = self.store.events.get(event_id)
        if not ev:
            raise HealthChainError("Event not found")
        ev["purposeCode"] = "insurance" if ev["purposeCode"] != "insurance" else "treatment"
        return ev

    def expiring(self, within_days=30):
        out = []
        for pid in {e["patientId"] for e in self.store.events.values()}:
            out += chaincode.flag_expiring(self.active_consents(pid), date.today(), within_days)
        return out
