from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey
from datetime import datetime, timezone
from database import Base

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(String, nullable=False)  # "patient" or "medic"

class PatientProfile(Base):
    __tablename__ = "patient_profiles"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True)
    blood_group = Column(String)
    allergies = Column(String)
    conditions = Column(String)
    medications = Column(String)
    allow_medic_access = Column(Boolean, default=True)

class Nominee(Base):
    __tablename__ = "nominees"
    id = Column(Integer, primary_key=True, index=True)
    patient_id = Column(Integer, ForeignKey("patient_profiles.id"))
    name = Column(String, nullable=False)
    phone = Column(String, nullable=False)
    relationship = Column(String)

class Band(Base):
    __tablename__ = "bands"
    id = Column(Integer, primary_key=True, index=True)
    band_uid = Column(String, unique=True, index=True, nullable=False)
    secret_key = Column(String, nullable=False)
    last_counter = Column(Integer, default=0)
    patient_id = Column(Integer, ForeignKey("patient_profiles.id"))

class AccessGrant(Base):
    __tablename__ = "access_grants"
    id = Column(Integer, primary_key=True, index=True)
    patient_id = Column(Integer, ForeignKey("patient_profiles.id"))
    medic_id = Column(Integer, ForeignKey("users.id"))
    reason = Column(String, nullable=False)
    expires_at = Column(DateTime, nullable=False)

class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True, index=True)
    patient_id = Column(Integer, ForeignKey("patient_profiles.id"))
    actor_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    action = Column(String, nullable=False)  # e.g., "TAP_VERIFIED", "SUMMARY_VIEWED"
    details = Column(String)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc))

from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, ForeignKey

class TapSession(Base):
    __tablename__ = "tap_sessions"

    id = Column(Integer, primary_key=True, index=True)
    patient_id = Column(Integer, ForeignKey("patient_profiles.id"), nullable=False)
    medic_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    band_uid = Column(String, nullable=False)
    status = Column(String, default="tapped")  # tapped, active, denied
    reason = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=True)
