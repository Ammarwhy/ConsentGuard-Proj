# We use pydantic schemas for request validation.
# Configured with extra='forbid' to reject unexpected or extra fields (Data Minimization FR-2).
# Free-text identifiers are limited to safe characters so markup or control characters never reach
# the database, logs, or pages (bugs C2, M5).

from typing import Optional, Literal
from pydantic import BaseModel, Field, ConfigDict

# The research purposes the system knows about. Shared by every request and the export query (bug M4).
PurposeType = Literal["survey-analysis", "clinical-observation", "behavioural-study"]

SafeIdPattern = r"^[A-Za-z0-9_.:-]+$"
VersionPattern = r"^[A-Za-z0-9_.-]+$"
ZipCodePattern = r"^[A-Za-z0-9 -]+$"


class UserLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # Usernames are restricted to safe characters so markup can never reach logs or pages (bug C2)
    Username: str = Field(..., min_length=2, max_length=50, pattern=r"^[A-Za-z0-9_.-]+$")
    Password: str = Field(..., min_length=4, max_length=128)


class ConsentAgreementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    SubjectId: str = Field(..., min_length=2, max_length=100, pattern=SafeIdPattern)
    ConsentVersion: str = Field(..., min_length=1, max_length=20, pattern=VersionPattern)
    Purpose: PurposeType


class ConsentWithdrawalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    SubjectId: str = Field(..., min_length=2, max_length=100, pattern=SafeIdPattern)
    Purpose: PurposeType


class ConsentVersionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    VersionId: str = Field(..., min_length=1, max_length=20, pattern=VersionPattern)
    Title: str = Field(..., min_length=3, max_length=120)
    ContentText: str = Field(..., min_length=10, max_length=5000)


class ResearchSubmissionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    SubjectId: str = Field(..., min_length=2, max_length=100, pattern=SafeIdPattern)
    Purpose: PurposeType
    ConsentVersion: str = Field(..., min_length=1, max_length=20, pattern=VersionPattern)
    Age: int = Field(..., ge=18, le=120)
    ZipCode: str = Field(..., min_length=3, max_length=10, pattern=ZipCodePattern)
    Gender: Literal["M", "F", "Other"]
    ClinicalNotes: str = Field(..., min_length=1, max_length=1000)


class ConfigUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    RetentionDays: Optional[int] = Field(None, ge=1, le=3650)
    KThreshold: Optional[int] = Field(None, ge=1, le=20)


class SubjectErasureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    SubjectId: str = Field(..., min_length=2, max_length=100, pattern=SafeIdPattern)
    # High-impact action: the caller must explicitly confirm
    Confirm: Literal[True]


class RetentionPurgeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    Confirm: Literal[True]
