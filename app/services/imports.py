"""
JSON import (bug H6). Validates the file on the server before any row is processed:
type (.json + JSON content type), size (MAX_IMPORT_BYTES), structure (a list, or {"Submissions": [...]},
at most MAX_IMPORT_ROWS rows), and fields (every row must pass ResearchSubmissionRequest).
Valid rows go through the same pipeline as a single submission.
"""

import json

from pydantic import ValidationError

from app.api.schemas import ResearchSubmissionRequest
from app.config import Settings
from app.repo.audit import RecordAuditEvent
from app.services import ServiceError
from app.services.submissions import ProcessSubmission

AllowedContentTypes = {"application/json", "text/json"}


def ReadUploadWithLimit(FileObject, MaxBytes):
    # Read one byte past the limit: if we get it, the file is too big (never loads an unbounded file)
    Data = FileObject.read(MaxBytes + 1)
    if len(Data) > MaxBytes:
        raise ServiceError(413, "ERR_IMPORT_TOO_LARGE", f"File is larger than {MaxBytes} bytes.")
    return Data


def ParseImportFile(Filename, ContentType, RawBytes):
    if not (Filename or "").lower().endswith(".json") or (ContentType or "").split(";")[0].strip().lower() not in AllowedContentTypes:
        raise ServiceError(400, "ERR_IMPORT_TYPE", "Only .json files with a JSON content type are accepted.")
    try:
        Parsed = json.loads(RawBytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ServiceError(400, "ERR_IMPORT_MALFORMED", "File is not valid UTF-8 JSON.")

    Rows = Parsed.get("Submissions") if isinstance(Parsed, dict) else Parsed
    if not isinstance(Rows, list) or not Rows:
        raise ServiceError(400, "ERR_IMPORT_STRUCTURE", 'Expected a non-empty list of submissions, or {"Submissions": [...]}.')
    if len(Rows) > Settings.MAX_IMPORT_ROWS:
        raise ServiceError(400, "ERR_IMPORT_STRUCTURE", f"At most {Settings.MAX_IMPORT_ROWS} rows per file.")
    return Rows


def ImportSubmissions(Filename, ContentType, FileObject, ActiveUser):
    try:
        RawBytes = ReadUploadWithLimit(FileObject, Settings.MAX_IMPORT_BYTES)
        Rows = ParseImportFile(Filename, ContentType, RawBytes)
    except ServiceError as Error:
        RecordAuditEvent(ActorUsername=ActiveUser["Username"], ActorRole=ActiveUser["Role"], ActionType="IMPORT_REJECTED",
                         Decision="DENY", DetailsDict={"ErrorCode": Error.ErrorCode})
        raise

    Results = []
    for Index, Row in enumerate(Rows):
        try:
            SubmissionData = ResearchSubmissionRequest.model_validate(Row)
        except ValidationError as Error:
            # Report which fields failed and why, but never echo the submitted values back
            Problems = [{"Field": ".".join(str(Part) for Part in Item["loc"]), "Problem": Item["msg"]} for Item in Error.errors()]
            Results.append({"Row": Index, "Status": "INVALID", "Errors": Problems})
            continue
        try:
            Outcome = ProcessSubmission(SubmissionData, ActiveUser, Source="IMPORT")
            Results.append({"Row": Index, "Status": "ACCEPTED", "PseudonymId": Outcome["PseudonymId"],
                            "Rule": Outcome["Decision"]["RuleName"]})
        except ServiceError as Error:
            Results.append({"Row": Index, "Status": "DUPLICATE" if Error.StatusCode == 409 else "DENIED",
                            "Rule": Error.Extra.get("Rule"), "Reason": Error.Message})

    Summary = {Status: sum(1 for Item in Results if Item["Status"] == Status)
               for Status in ("ACCEPTED", "DENIED", "DUPLICATE", "INVALID")}
    RecordAuditEvent(ActorUsername=ActiveUser["Username"], ActorRole=ActiveUser["Role"], ActionType="IMPORT_COMPLETED",
                     Decision="ALLOW", DetailsDict={"Rows": len(Rows), **Summary})

    return {
        "TotalRows": len(Rows),
        "Accepted": Summary["ACCEPTED"],
        "Denied": Summary["DENIED"],
        "Duplicates": Summary["DUPLICATE"],
        "Invalid": Summary["INVALID"],
        "Rows": Results
    }
