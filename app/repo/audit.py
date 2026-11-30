"""
Here we have implemented a tamper-evident audit log subsystem.
Each log entry includes the SHA-256 hash of the previous log entry combined with its own data,
forming a cryptographic hash chain.
Provides verification function to detect if any historical record was altered or deleted.
"""

import hashlib
import json
from datetime import datetime, timezone
from app.repo.database import DbSession

GenesisHash = "GENESIS_HASH_00000000000000000000000000000000000000000000000000000000"


def CalculateLogHash(PreviousHash, Timestamp, ActorUsername, ActorRole, ActionType, Decision, DetailsJson):
    
    ContentToHash = f"{PreviousHash}|{Timestamp}|{ActorUsername}|{ActorRole}|{ActionType}|{Decision}|{DetailsJson}"
    return hashlib.sha256(ContentToHash.encode("utf-8")).hexdigest()


def RecordAuditEvent(ActorUsername, ActorRole, ActionType, Decision, DetailsDict, PathToDb=None):
    # Must not be called while the caller holds an uncommitted write on another connection (it would wait for that lock).
    # Redact sensitive parameters if present
    SafeDetails = dict(DetailsDict)
    SensitiveKeys = ["Password", "PasswordHash", "SecretKey", "FieldEncryptionKey"]
    for KeyItem in SensitiveKeys:
        if KeyItem in SafeDetails:
            SafeDetails[KeyItem] = "[REDACTED]"

    DetailsJson = json.dumps(SafeDetails, sort_keys=True)
    CurrentTimestamp = datetime.now(timezone.utc).isoformat()

    # BEGIN IMMEDIATE takes the write lock before we read the latest hash, so two concurrent
    # requests can never both chain from the same parent entry (which would fork the chain).
    with DbSession(PathToDb, Immediate=True) as Connection:
        Cursor = Connection.cursor()
        Cursor.execute("SELECT CurrentHash FROM AuditLog ORDER BY LogId DESC LIMIT 1")
        LatestRow = Cursor.fetchone()

        # Genesis hash if this is the very first entry
        PreviousHash = LatestRow["CurrentHash"] if LatestRow else GenesisHash

        NewHash = CalculateLogHash(
            PreviousHash=PreviousHash,
            Timestamp=CurrentTimestamp,
            ActorUsername=ActorUsername,
            ActorRole=ActorRole,
            ActionType=ActionType,
            Decision=Decision,
            DetailsJson=DetailsJson
        )

        Cursor.execute("""
            INSERT INTO AuditLog (
                Timestamp, ActorUsername, ActorRole, ActionType, Decision, DetailsJson, PreviousHash, CurrentHash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            CurrentTimestamp,
            ActorUsername,
            ActorRole,
            ActionType,
            Decision,
            DetailsJson,
            PreviousHash,
            NewHash
        ))

    return NewHash


def VerifyAuditChain(PathToDb=None):
    
    with DbSession(PathToDb) as Connection:
        AllLogs = Connection.execute("""
            SELECT LogId, Timestamp, ActorUsername, ActorRole, ActionType, Decision, DetailsJson, PreviousHash, CurrentHash
            FROM AuditLog ORDER BY LogId ASC
        """).fetchall()

    if not AllLogs:
        return {
            "IsValid": True,
            "TotalEntries": 0,
            "ErrorMessage": "Audit log is empty."
        }

    ExpectedPreviousHash = GenesisHash

    for Row in AllLogs:
        LogId = Row["LogId"]
        StoredPrevHash = Row["PreviousHash"]
        StoredCurrentHash = Row["CurrentHash"]

        # Check 1: Does stored previous hash match what we calculated from the previous entry?
        if StoredPrevHash != ExpectedPreviousHash:
            return {
                "IsValid": False,
                "TotalEntries": len(AllLogs),
                "BrokenAtLogId": LogId,
                "ErrorMessage": f"Hash chain broken at LogId {LogId}: expected previous hash {ExpectedPreviousHash}, but found {StoredPrevHash}."
            }

        # Check 2: Re-calculate current row's hash from its contents
        CalculatedCurrentHash = CalculateLogHash(
            PreviousHash=StoredPrevHash,
            Timestamp=Row["Timestamp"],
            ActorUsername=Row["ActorUsername"],
            ActorRole=Row["ActorRole"],
            ActionType=Row["ActionType"],
            Decision=Row["Decision"],
            DetailsJson=Row["DetailsJson"]
        )

        if CalculatedCurrentHash != StoredCurrentHash:
            return {
                "IsValid": False,
                "TotalEntries": len(AllLogs),
                "BrokenAtLogId": LogId,
                "ErrorMessage": f"Tampering detected at LogId {LogId}: content does not match stored hash."
            }

        ExpectedPreviousHash = StoredCurrentHash

    return {
        "IsValid": True,
        "TotalEntries": len(AllLogs),
        "ErrorMessage": None
    }

