"""
Creates a .env file in the repository root with freshly generated secret keys.

Usage:  python scripts/generate_env.py          (keeps a working .env; replaces a broken or outdated one)
        python scripts/generate_env.py --force  (always regenerates; existing encrypted data becomes unreadable)

An existing .env is replaced automatically (after a backup to .env.old) when its keys are missing,
malformed or published in the repository, for example a .env copied from the old .env.example.
The app cannot start with such a file, so nothing can have been encrypted with it.
"""

import secrets
import sys
from pathlib import Path

RepoRoot = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RepoRoot))

from app.envcheck import FindLegacyNames, KeyProblems, ReadEnvFile  # noqa: E402

ExampleFile = RepoRoot / ".env.example"
TargetFile = RepoRoot / ".env"
BackupFile = RepoRoot / ".env.old"


def BuildEnvText():
    Lines = []
    for Line in ExampleFile.read_text(encoding="utf-8").splitlines():
        if Line.startswith("FIELD_ENCRYPTION_KEY=") or Line.startswith("PSEUDONYM_KEY="):
            Name = Line.split("=", 1)[0]
            Line = f"{Name}={secrets.token_hex(32)}"
        Lines.append(Line)
    return "\n".join(Lines) + "\n"


def Main():
    Force = "--force" in sys.argv
    if TargetFile.exists():
        Existing = ReadEnvFile(TargetFile)
        Problems = KeyProblems(Existing)
        Legacy = FindLegacyNames(Existing)
        if Problems:
            TargetFile.replace(BackupFile)
            print("Existing .env cannot be used: " + "; ".join(Problems) + ".")
            if Legacy:
                print("It was copied from the old .env.example (contains " + ", ".join(Legacy) + ").")
            print(f"Moved it to {BackupFile.name} and created a new .env.")
            print("If consentguard.db was created with the old setup, delete it and run the seed again.")
            TargetFile.write_text(BuildEnvText(), encoding="utf-8")
            return
        if not Force:
            if Legacy:
                print("Note: .env still contains unused old names (" + ", ".join(Legacy) + "); they are ignored.")
            print(".env already exists and its keys are valid; leaving it unchanged (use --force to regenerate keys).")
            return
        print("WARNING: regenerating keys. Delete consentguard.db and re-seed, or old data will not decrypt.")
    TargetFile.write_text(BuildEnvText(), encoding="utf-8")
    print(f"Created {TargetFile.name} with new random keys. Keep it private and never commit it.")


if __name__ == "__main__":
    Main()
