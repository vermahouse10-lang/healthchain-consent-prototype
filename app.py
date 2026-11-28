"""HealthChain demo portal (Flask). Run: python app.py  ->  http://127.0.0.1:5000

Role views (patient / doctor / auditor) are enforced with an X-Role header for demo
purposes only. This is NOT real authentication.
"""
from functools import wraps

from flask import Flask, jsonify, request, send_from_directory

from healthchain.chaincode import ChaincodeError
from healthchain.service import HealthChain, HealthChainError
from healthchain.store import KeyDestroyed

app = Flask(__name__, static_folder="static")
hc = None

# Synthetic patients only. No real personal data.
PATIENTS = [("PAT-001", "Asha Rao", 34, "Female"), ("PAT-002", "Rohan Iyer", 45, "Male"),
            ("PAT-003", "Meera Nair", 12, "Female"), ("PAT-004", "Kabir Shah", 29, "Male"),
            ("PAT-005", "Divya Menon", 52, "Female"), ("PAT-006", "Neel Joshi", 28, "Male"),
            ("PAT-007", "Sana Khan", 60, "Female"), ("PAT-008", "Arjun Das", 24, "Male"),
            ("PAT-009", "Tara Gill", 38, "Female"), ("PAT-010", "Vikas Rane", 19, "Male")]


def seed():
    global hc
    hc = HealthChain(block_size=1)
    for pid, name, age, gender in PATIENTS:
        hc.register_patient(pid, {"name": name, "age": age, "gender": gender})
    for pid in ("PAT-001", "PAT-002", "PAT-004", "PAT-006"):
        hc.grant_consent(pid, "lab_reports", "treatment")
    hc.grant_consent("PAT-005", "lab_reports", "insurance")


seed()


def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        def inner(*a, **k):
            if request.headers.get("X-Role") not in roles:
                return jsonify(error="Not allowed for this role"), 403
            return fn(*a, **k)
        return inner
    return deco


@app.errorhandler(ValueError)          # ChaincodeError and HealthChainError are ValueErrors
def bad_request(e):
    return jsonify(error=str(e)), 400


@app.errorhandler(KeyDestroyed)
def gone(e):
    return jsonify(error=str(e)), 410


@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.get("/api/patients")
def patients():
    rows = []
    for pid, *_ in PATIENTS:
        rows.append({"patientId": pid, "erased": hc.store.is_erased(pid),
                     "consents": [{"eventId": g["eventId"], "purpose": g["purposeCode"],
                                   "category": g["dataCategory"], "expiry": g["expiryDate"]}
                                  for g in hc.active_consents(pid)]})
    return jsonify(rows)


@app.get("/api/patient/<pid>")
@role_required("patient")
def patient_view(pid):
    erased = hc.store.is_erased(pid)
    history = [e for e in hc.store.events.values() if e["patientId"] == pid]
    return jsonify(patientId=pid, erased=erased,
                   profile=None if erased else hc.store.read_profile(pid),
                   consents=hc.active_consents(pid), history=history)


@app.get("/api/patients/<pid>/record")
@role_required("doctor")
def doctor_record(pid):
    ok = any(g["purposeCode"] in ("treatment", "emergency_care") for g in hc.active_consents(pid))
    if not ok:
        return jsonify(error="No active treatment consent. Access denied."), 403
    return jsonify(hc.store.read_profile(pid))


@app.post("/api/consent")
@role_required("patient")
def consent():
    d = request.get_json()
    return jsonify(hc.grant_consent(d["patientId"], d["dataCategory"], d["purposeCode"],
                                    d.get("expiryDays", 365))), 201


@app.post("/api/revoke")
@role_required("patient")
def revoke():
    return jsonify(hc.revoke_consent(request.get_json()["eventId"]))


@app.post("/api/correct")
@role_required("patient")
def correct():
    d = request.get_json()
    return jsonify(hc.correct_record(d["patientId"], d["field"], d["value"]))


@app.post("/api/erase")
@role_required("patient")
def erase():
    return jsonify(hc.erase_patient(request.get_json()["patientId"]))


@app.get("/api/ledger")
@role_required("auditor")
def ledger():
    return jsonify(blocks=hc.ledger.blocks, events=hc.store.events, expiring=hc.expiring(30))


@app.post("/api/tamper")
@role_required("auditor")
def tamper():
    hc.simulate_tamper(request.get_json()["eventId"])
    return jsonify(message="Off-chain record changed without going through the chaincode")


@app.post("/api/verify")
@role_required("auditor")
def verify():
    return jsonify(hc.audit())


@app.post("/api/reset")
def reset():
    seed()
    return jsonify(message="Demo reset")


if __name__ == "__main__":
    app.run(debug=False, port=5000)
