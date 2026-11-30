"""
Configuration settings for the application.

Values come from environment variables or the project's .env file (environment variables win).
The encryption and pseudonym keys have NO defaults: the app refuses to start without them,
so secrets never live in source code. Generate a .env with:  python scripts/generate_env.py
"""

import os
import sys
from pathlib import Path

from pydantic import Field, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.envcheck import KeyProblem, LegacyHint, ReadEnvFile

# Repository root (app/config.py -> app -> repository)
BaseDirectory = Path(__file__).resolve().parent.parent

# Which .env file to read. Tests point this somewhere empty so a developer's .env is never used.
EnvFilePath = os.getenv("CONSENTGUARD_ENV_FILE", str(BaseDirectory / ".env"))


class AppSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=EnvFilePath, env_file_encoding="utf-8", extra="ignore")

    APP_ENV: str = "development"
    APP_HOST: str = "127.0.0.1"
    APP_PORT: int = 8000

    DATABASE_PATH: str = str(BaseDirectory / "consentguard.db")

    # 32-byte keys, hex encoded (64 characters). Required, no defaults.
    FIELD_ENCRYPTION_KEY: str
    PSEUDONYM_KEY: str

    # Default policy thresholds (an admin can change them at runtime; changes are audited)
    DEFAULT_RETENTION_DAYS: int = Field(90, ge=1, le=3650)
    DEFAULT_K_THRESHOLD: int = Field(3, ge=1, le=20)

    # Sessions and abuse protection
    SESSION_HOURS: int = Field(8, ge=1, le=72)
    LOGIN_RATE_LIMIT: str = "10/minute"
    SENSITIVE_RATE_LIMIT: str = "60/minute"
    LOCKOUT_THRESHOLD: int = Field(5, ge=1)
    LOCKOUT_MINUTES: int = Field(15, ge=1)

    # Upload limits for the JSON import endpoint
    MAX_IMPORT_BYTES: int = 256 * 1024
    MAX_IMPORT_ROWS: int = 500
    # Largest request body accepted for any other API call (bytes); checked before the body is parsed
    MAX_REQUEST_BYTES: int = 64 * 1024

    # An identical submission (same subject, purpose, version, fields and notes) within this window is a duplicate
    DUPLICATE_WINDOW_HOURS: int = Field(24, ge=1)

    @field_validator("FIELD_ENCRYPTION_KEY", "PSEUDONYM_KEY")
    @classmethod
    def MustBe32ByteHex(cls, Value, Info):
        Problem = KeyProblem(Info.field_name, Value)
        if Problem:
            raise ValueError(Problem)
        return Value


def LoadSettings():
    try:
        return AppSettings()
    except ValidationError as Error:
        Problems = "; ".join(f"{Item['loc'][0]}: {Item['msg']}" for Item in Error.errors())
        # Fail fast with a clear message instead of starting with weak or missing secrets.
        # Only the variable names are printed, never their values.
        sys.stderr.write(
            "ConsentGuard configuration error: " + Problems + "\n"
            + (LegacyHint(ReadEnvFile(EnvFilePath))
               or "Create a .env file with fresh keys by running:  python scripts/generate_env.py\n")
        )
        raise SystemExit(2)


Settings = LoadSettings()

# Module-level names used by the rest of the app
# A relative DATABASE_PATH is resolved against the repository root, not the current folder
DatabasePath = str(Path(Settings.DATABASE_PATH) if Path(Settings.DATABASE_PATH).is_absolute() else BaseDirectory / Settings.DATABASE_PATH)
FieldEncryptionKeyHex = Settings.FIELD_ENCRYPTION_KEY
PseudonymKeyHex = Settings.PSEUDONYM_KEY
DefaultRetentionDays = Settings.DEFAULT_RETENTION_DAYS
DefaultKThreshold = Settings.DEFAULT_K_THRESHOLD
ServerHost = Settings.APP_HOST
ServerPort = Settings.APP_PORT
