import hmac
import hashlib
import secrets
from typing import Literal, Optional
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr
from sqlalchemy.orm import Session

from datetime import datetime, timedelta
from pydantic import BaseModel, EmailStr, Field


from database import engine, get_db
import models
import auth

models.Base.metadata.create_all(bind=engine)

app = FastAPI(title="MedibandHEALTH API")

# --- Pydantic Schemas ---
class UserRegister(BaseModel):
    email: EmailStr
    password: str
    role: Literal["patient", "medic"]

class ProfileUpdate(BaseModel):
    blood_group: Optional[str] = None
    allergies: Optional[str] = None
    conditions: Optional[str] = None
    medications: Optional[str] = None
    allow_medic_access: bool = True

class NomineeCreate(BaseModel):
    name: str
    phone: str
    relationship: Optional[str] = None

class BandLinkRequest(BaseModel):
    band_uid: str

class BandTapVerifyRequest(BaseModel):
    band_uid: str
    counter: int
    signature: str

class BandTapVerifyRequest(BaseModel):
    band_uid: str
    counter: int
    signature: str

# ---> PASTE THIS RIGHT HERE <---
class AccessReasonRequest(BaseModel):
    session_id: int
    reason: str = Field(..., min_length=5, description="Emergency reason (at least 5 characters)")


# --- Health & Auth Routes (Steps 1 & 3) ---
@app.get("/")
def read_root():
    return {"status": "ok"}

@app.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(user_data: UserRegister, db: Session = Depends(get_db)):
    existing = db.query(models.User).filter(models.User.email == user_data.email).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")

    new_user = models.User(
        email=user_data.email,
        hashed_password=auth.hash_password(user_data.password),
        role=user_data.role
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    if new_user.role == "patient":
        profile = models.PatientProfile(user_id=new_user.id)
        db.add(profile)
        db.commit()

    return {"id": new_user.id, "email": new_user.email, "role": new_user.role}

@app.post("/auth/login")
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == form_data.username).first()
    if not user or not auth.verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Incorrect email or password")

    access_token = auth.create_access_token(data={"sub": user.email, "role": user.role})
    return {"access_token": access_token, "token_type": "bearer"}

@app.get("/users/me")
def read_my_profile(current_user: models.User = Depends(auth.get_current_user)):
    return {"id": current_user.id, "email": current_user.email, "role": current_user.role}

# --- Patient Emergency Summary & Nominees (Step 4) ---
@app.get("/patient/summary")
def get_my_summary(
    current_user: models.User = Depends(auth.require_role("patient")),
    db: Session = Depends(get_db)
):
    profile = db.query(models.PatientProfile).filter(models.PatientProfile.user_id == current_user.id).first()
    nominees = db.query(models.Nominee).filter(models.Nominee.patient_id == profile.id).all()
    return {
        "patient_id": profile.id,
        "blood_group": profile.blood_group,
        "allergies": profile.allergies,
        "conditions": profile.conditions,
        "medications": profile.medications,
        "allow_medic_access": profile.allow_medic_access,
        "nominees": [
            {"id": n.id, "name": n.name, "phone": n.phone, "relationship": n.relationship}
            for n in nominees
        ]
    }

@app.put("/patient/summary")
def update_my_summary(
    data: ProfileUpdate,
    current_user: models.User = Depends(auth.require_role("patient")),
    db: Session = Depends(get_db)
):
    profile = db.query(models.PatientProfile).filter(models.PatientProfile.user_id == current_user.id).first()
    profile.blood_group = data.blood_group
    profile.allergies = data.allergies
    profile.conditions = data.conditions
    profile.medications = data.medications
    profile.allow_medic_access = data.allow_medic_access
    db.commit()
    db.refresh(profile)
    return {"message": "Emergency summary updated", "patient_id": profile.id}

@app.post("/patient/nominees", status_code=status.HTTP_201_CREATED)
def add_nominee(
    nominee_data: NomineeCreate,
    current_user: models.User = Depends(auth.require_role("patient")),
    db: Session = Depends(get_db)
):
    profile = db.query(models.PatientProfile).filter(models.PatientProfile.user_id == current_user.id).first()
    nominee = models.Nominee(
        patient_id=profile.id,
        name=nominee_data.name,
        phone=nominee_data.phone,
        relationship=nominee_data.relationship
    )
    db.add(nominee)
    db.commit()
    db.refresh(nominee)
    return {"id": nominee.id, "name": nominee.name, "phone": nominee.phone, "relationship": nominee.relationship}

@app.delete("/patient/nominees/{nominee_id}")
def delete_nominee(
    nominee_id: int,
    current_user: models.User = Depends(auth.require_role("patient")),
    db: Session = Depends(get_db)
):
    profile = db.query(models.PatientProfile).filter(models.PatientProfile.user_id == current_user.id).first()
    nominee = db.query(models.Nominee).filter(
        models.Nominee.id == nominee_id,
        models.Nominee.patient_id == profile.id
    ).first()
    if not nominee:
        raise HTTPException(status_code=404, detail="Nominee not found")
    db.delete(nominee)
    db.commit()
    return {"message": "Nominee removed"}

# --- NFC Band Linking & Tap Verification (Step 5) ---
@app.post("/patient/bands/link", status_code=status.HTTP_201_CREATED)
def link_nfc_band(
    band_data: BandLinkRequest,
    current_user: models.User = Depends(auth.require_role("patient")),
    db: Session = Depends(get_db)
):
    existing_band = db.query(models.Band).filter(models.Band.band_uid == band_data.band_uid).first()
    if existing_band:
        raise HTTPException(status_code=400, detail="Band UID is already registered")

    profile = db.query(models.PatientProfile).filter(models.PatientProfile.user_id == current_user.id).first()
    generated_secret = secrets.token_hex(16)

    new_band = models.Band(
        band_uid=band_data.band_uid,
        secret_key=generated_secret,
        last_counter=0,
        patient_id=profile.id
    )
    db.add(new_band)
    db.commit()
    db.refresh(new_band)

    return {
        "message": "NFC band linked successfully",
        "band_uid": new_band.band_uid,
        "secret_key": new_band.secret_key,
        "patient_id": new_band.patient_id
    }

@app.post("/records/reason")
def submit_emergency_reason(
    data: AccessReasonRequest,
    current_user: models.User = Depends(auth.require_role("medic")),
    db: Session = Depends(get_db)
):
    session = db.query(models.TapSession).filter(
        models.TapSession.id == data.session_id,
        models.TapSession.medic_id == current_user.id
    ).first()
    if not session:
        raise HTTPException(status_code=404, detail="Tap session not found")

    if session.status != "tapped":
        raise HTTPException(status_code=400, detail=f"Session already in status: {session.status}")

    profile = db.query(models.PatientProfile).filter(models.PatientProfile.id == session.patient_id).first()
    session.reason = data.reason

    if not profile.allow_medic_access:
        session.status = "denied"
        db.add(models.AuditLog(
            patient_id=profile.id,
            action="ACCESS_DENIED",
            details=f"Medic {current_user.email} denied (patient opted out). Reason: {data.reason}"
        ))
        db.commit()
        raise HTTPException(status_code=403, detail="Patient has opted out of emergency access")

    session.status = "active"
    session.expires_at = datetime.utcnow() + timedelta(minutes=15)
    db.add(models.AuditLog(
        patient_id=profile.id,
        action="BREAK_GLASS_ACTIVATED",
        details=f"Medic {current_user.email} unlocked summary for 15 mins. Reason: {data.reason}"
    ))
    db.commit()

    return {
        "session_id": session.id,
        "status": session.status,
        "expires_at": session.expires_at
    }

@app.get("/records/summary/{session_id}")
def get_emergency_summary(
    session_id: int,
    current_user: models.User = Depends(auth.require_role("medic")),
    db: Session = Depends(get_db)
):
    session = db.query(models.TapSession).filter(models.TapSession.id == session_id).first()

    if (
        not session
        or session.medic_id != current_user.id
        or session.status != "active"
        or not session.expires_at
        or datetime.utcnow() > session.expires_at
    ):
        raise HTTPException(status_code=403, detail="Access forbidden: session invalid, inactive, or expired")

    profile = db.query(models.PatientProfile).filter(models.PatientProfile.id == session.patient_id).first()

    db.add(models.AuditLog(
        patient_id=profile.id,
        action="SUMMARY_VIEWED",
        details=f"Medic {current_user.email} viewed emergency summary (session={session.id})"
    ))
    db.commit()

    return {
        "patient_id": profile.id,
        "blood_group": profile.blood_group,
        "allergies": profile.allergies,
        "conditions": profile.conditions,
        "medications": profile.medications,
        "expires_at": session.expires_at
    }


@app.get("/demo/simulate-tap/{band_uid}")
def simulate_nfc_tap(band_uid: str, db: Session = Depends(get_db)):
    band = db.query(models.Band).filter(models.Band.band_uid == band_uid).first()
    if not band:
        raise HTTPException(status_code=404, detail="Unknown NFC band")

    next_counter = band.last_counter + 1
    message = f"{band.band_uid}:{next_counter}".encode()
    signature = hmac.new(band.secret_key.encode(), message, hashlib.sha256).hexdigest()

    return {
        "band_uid": band.band_uid,
        "counter": next_counter,
        "signature": signature
    }


@app.post("/bands/verify-tap")
def verify_band_tap(
    tap_data: BandTapVerifyRequest,
    current_user: models.User = Depends(auth.require_role("medic")),
    db: Session = Depends(get_db)
):
    band = db.query(models.Band).filter(models.Band.band_uid == tap_data.band_uid).first()
    if not band:
        raise HTTPException(status_code=404, detail="Unknown NFC band")

    if tap_data.counter <= band.last_counter:
        raise HTTPException(status_code=400, detail="Replay detected: tap counter must be higher than last tap")

    message = f"{tap_data.band_uid}:{tap_data.counter}".encode()
    expected_sig = hmac.new(band.secret_key.encode(), message, hashlib.sha256).hexdigest()

    if not hmac.compare_digest(expected_sig, tap_data.signature):
        raise HTTPException(status_code=401, detail="Invalid cryptographic tap signature")

    band.last_counter = tap_data.counter

    session = models.TapSession(
        patient_id=band.patient_id,
        medic_id=current_user.id,
        band_uid=band.band_uid,
        status="tapped"
    )
    db.add(session)
    db.add(models.AuditLog(
        patient_id=band.patient_id,
        action="TAP_VERIFIED",
        details=f"Medic {current_user.email} tapped {band.band_uid} (counter={tap_data.counter})"
    ))
    db.commit()
    db.refresh(session)

    return {
        "verified": True,
        "session_id": session.id,
        "status": session.status,
        "message": "Tap verified. Submit emergency reason to unlock summary."
    }

@app.post("/records/reason")
def submit_emergency_reason(
    data: AccessReasonRequest,
    current_user: models.User = Depends(auth.require_role("medic")),
    db: Session = Depends(get_db)
):
    session = db.query(models.TapSession).filter(
        models.TapSession.id == data.session_id,
        models.TapSession.medic_id == current_user.id
    ).first()
    if not session:
        raise HTTPException(status_code=404, detail="Tap session not found")

    if session.status != "tapped":
        raise HTTPException(status_code=400, detail=f"Session already in status: {session.status}")

    profile = db.query(models.PatientProfile).filter(models.PatientProfile.id == session.patient_id).first()
    session.reason = data.reason

    if not profile.allow_medic_access:
        session.status = "denied"
        db.add(models.AuditLog(
            patient_id=profile.id,
            action="ACCESS_DENIED",
            details=f"Medic {current_user.email} denied (patient opted out). Reason: {data.reason}"
        ))
        db.commit()
        raise HTTPException(status_code=403, detail="Patient has opted out of emergency access")

    session.status = "active"
    session.expires_at = datetime.utcnow() + timedelta(minutes=15)
    db.add(models.AuditLog(
        patient_id=profile.id,
        action="BREAK_GLASS_ACTIVATED",
        details=f"Medic {current_user.email} unlocked summary for 15 mins. Reason: {data.reason}"
    ))
    db.commit()

    return {
        "session_id": session.id,
        "status": session.status,
        "expires_at": session.expires_at
    }

@app.get("/records/summary/{session_id}")
def get_emergency_summary(
    session_id: int,
    current_user: models.User = Depends(auth.require_role("medic")),
    db: Session = Depends(get_db)
):
    session = db.query(models.TapSession).filter(models.TapSession.id == session_id).first()

    if (
        not session
        or session.medic_id != current_user.id
        or session.status != "active"
        or not session.expires_at
        or datetime.utcnow() > session.expires_at
    ):
        raise HTTPException(status_code=403, detail="Access forbidden: session invalid, inactive, or expired")

    profile = db.query(models.PatientProfile).filter(models.PatientProfile.id == session.patient_id).first()

    db.add(models.AuditLog(
        patient_id=profile.id,
        action="SUMMARY_VIEWED",
        details=f"Medic {current_user.email} viewed emergency summary (session={session.id})"
    ))
    db.commit()

    return {
        "patient_id": profile.id,
        "blood_group": profile.blood_group,
        "allergies": profile.allergies,
        "conditions": profile.conditions,
        "medications": profile.medications,
        "expires_at": session.expires_at
    }


# --- Step 7: Append-Only Audit Log & History ---
@app.get("/patient/history")
def get_my_audit_history(
    current_user: models.User = Depends(auth.require_role("patient")),
    db: Session = Depends(get_db)
):
    profile = db.query(models.PatientProfile).filter(models.PatientProfile.user_id == current_user.id).first()
    logs = (
        db.query(models.AuditLog)
        .filter(models.AuditLog.patient_id == profile.id)
        .order_by(models.AuditLog.id.desc())
        .all()
    )
    return {
        "patient_id": profile.id,
        "total_events": len(logs),
        "history": [
            {
                "id": log.id,
                "action": log.action,
                "details": log.details,
                "timestamp": getattr(log, "timestamp", getattr(log, "created_at", None))
            }
            for log in logs
        ]
    }

