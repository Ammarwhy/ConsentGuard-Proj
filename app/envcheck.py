"""
Checks on a .env file, shared by app/config.py and scripts/generate_env.py.

Importing this module has no side effects (unlike app.config, which stops the process when the keys are bad),
so the env generator can use it to decide whether an existing .env must be replaced.
"""

import re
from pathlib import Path

RequiredKeys = ("FIELD_ENCRYPTION_KEY", "PSEUDONYM_KEY")

HexKeyPattern = re.compile(r"^[0-9a-fA-F]{64}$")

# Names from the first .env.example. The app never read them, so a .env containing them was copied
# from that old example and predates the H4 fix.
RenamedNames = {
    "HMAC_PSEUDONYMIZATION_KEY": "PSEUDONYM_KEY",
    "DATABASE_URL": "DATABASE_PATH",
    "K_ANONYMITY_THRESHOLD": "DEFAULT_K_THRESHOLD",
}
RemovedNames = {"SECRET_KEY"}  # sessions are stored server-side; no signing secret is needed
LegacyNames = set(RenamedNames) | RemovedNames

# Keys that were published in this repository (old .env.example values and old hard-coded defaults).
# Anyone can read them on GitHub, so data protected by them is not protected at all.
PublishedKeys = {
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
    "ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211",
}


def ReadEnvFile(FilePath):
    """Returns {NAME: value} for the KEY=VALUE lines of a .env file ({} if the file does not exist)."""
    Path_ = Path(FilePath)
    if not Path_.is_file():
        return {}
    Values = {}
    for Line in Path_.read_text(encoding="utf-8", errors="replace").splitlines():
        Line = Line.strip()
        if not Line or Line.startswith("#") or "=" not in Line:
            continue
        Name, Value = Line.split("=", 1)
        Values[Name.strip()] = Value.strip().strip('"').strip("'")
    return Values


def FindLegacyNames(Values):
    return sorted(Name for Name in Values if Name in LegacyNames)


def KeyProblem(Name, Value):
    """Why a key value is unusable, or None if it is fine."""
    if not Value:
        return f"{Name} is missing"
    if not HexKeyPattern.match(Value):
        return f"{Name} must be 64 hex characters (32 bytes)"
    if Value.lower() in PublishedKeys:
        return f"{Name} is a key published in the repository; generate a private one"
    return None


def KeyProblems(Values):
    return [Problem for Name in RequiredKeys if (Problem := KeyProblem(Name, Values.get(Name)))]


def LegacyHint(Values):
    """One-paragraph explanation for a .env copied from the old example, or '' if it is not one."""
    Found = FindLegacyNames(Values)
    if not Found:
        return ""
    Renamed = ", ".join(f"{Old} -> {RenamedNames[Old]}" if Old in RenamedNames else f"{Old} (no longer used)" for Old in Found)
    return (
        "Your .env was copied from the old .env.example (it contains " + ", ".join(Found) + ").\n"
        "Those names were never read by the app. Renamed/removed: " + Renamed + ".\n"
        "Fix: run  python scripts/generate_env.py  (it backs up the old file and writes a new .env),\n"
        "then delete consentguard.db and run the seed again.\n"
    )
