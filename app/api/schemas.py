# We use pydantic schemas for request validation.
# Configured with extra='forbid' to reject unexpected or extra fields (Data Minimization FR-2).

from typing import Optional
from pydantic import BaseModel, Field, ConfigDict


class UserLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # Usernames are restricted to safe characters so markup can never reach logs or pages (bug C2)
    Username: str = Field(..., min_length=2, max_length=50, pattern=r"^[A-Za-z0-9_.-]+$")
    Password: str = Field(..., min_length=4, max_length=128)


class ConfigUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    RetentionDays: Optional[int] = Field(None, ge=1, le=3650)
    KThreshold: Optional[int] = Field(None, ge=1, le=20)
