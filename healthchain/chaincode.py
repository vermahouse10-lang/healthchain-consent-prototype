"""DPDP validation rules, written as a Python stand-in for Hyperledger Fabric chaincode.

Rule 1  Field completeness        (DPDP Sec. 6(3))
Rule 2  Purpose validity          (DPDP Sec. 7)
Rule 3  Retention marking         (DPDP Sec. 8(6))  - flags only, never deletes
Rule 4  Correction as a new event (DPDP Sec. 12(b)) - original event is never overwritten
Rule 5  Erasure via key destruction (DPDP Sec. 12(c)) - implemented in service.py / store.py
"""
from datetime import date, datetime

REQUIRED_FIELDS = ("patientId", "organisationId", "dataCategory", "purposeCode",
                   "consentType", "timestamp", "expiryDate")
APPROVED_PURPOSES = {"treatment", "insurance", "anonymised_research", "emergency_care"}
EVENT_TYPES = {"CONSENT_GRANTED", "CONSENT_REVOKED", "CORRECTION_FULFILLED", "ERASURE_FULFILLED"}


class ChaincodeError(ValueError):
    pass


def validate(event: dict):
    missing = [f for f in REQUIRED_FIELDS if not event.get(f)]
    if missing:                                                       # Rule 1
        raise ChaincodeError(f"Rule 1: missing required fields: {', '.join(missing)}")
    if event.get("eventType") not in EVENT_TYPES:
        raise ChaincodeError("Unknown event type")
    if event["purposeCode"] not in APPROVED_PURPOSES:                 # Rule 2
        raise ChaincodeError(f"Rule 2: purpose '{event['purposeCode']}' is not on the approved list")
    if event["eventType"] == "CONSENT_GRANTED":
        try:
            expiry = date.fromisoformat(event["expiryDate"])
            granted = datetime.fromisoformat(event["timestamp"]).date()
        except ValueError:
            raise ChaincodeError("Rule 1: timestamp/expiryDate must be ISO formatted")
        if expiry <= granted:
            raise ChaincodeError("Rule 1: expiryDate must be after the grant date")


def flag_expiring(active_grants, today: date, within_days=30):
    """Rule 3: mark consents that expire soon for review. Flags only; nothing is deleted."""
    flagged = []
    for g in active_grants:
        days_left = (date.fromisoformat(g["expiryDate"]) - today).days
        if days_left <= within_days:
            flagged.append({**g, "daysLeft": days_left})
    return flagged
