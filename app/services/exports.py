"""
Sanitized export (FR-6): retention filter, then k-anonymity review with suppression of risky groups.
The same result feeds the JSON export and the CSV report download.
"""

import csv
import io

from app.engine.rules import AssessReidentificationRisk, CheckRetention, SplitByKAnonymity
from app.repo.audit import RecordAuditEvent
from app.repo.database import DbSession
from app.repo.decisions import RecordPolicyDecision
from app.repo.settings import GetPolicySettings

QuasiIdentifierFields = ["Age", "ZipCode", "Gender"]
ExportColumns = ["SubmissionId", "PseudonymId", "Purpose", "Age", "ZipCode", "Gender", "SubmittedAt", "Status"]


def BuildSanitizedExport(Purpose, ActiveUser, Format="JSON"):
    with DbSession() as Connection:
        RetentionDays, KThreshold = GetPolicySettings(Connection)
        Records = [dict(Row) for Row in Connection.execute("""
            SELECT SubmissionId, PseudonymId, Purpose, Age, ZipCode, Gender, SubmittedAt, Status
            FROM Submissions
            WHERE Purpose = ? AND Status = 'ACTIVE'
            ORDER BY SubmissionId
        """, (Purpose,)).fetchall()]

        # 1. Retention: expired records are never released (T4)
        ValidRecords, ExpiredIds = [], []
        for RecordItem in Records:
            if CheckRetention(RecordItem["SubmittedAt"], RetentionDays)["Decision"] == "DENY":
                ExpiredIds.append(RecordItem["SubmissionId"])
            else:
                ValidRecords.append(RecordItem)

        # 2. Re-identification review (T5): records in groups smaller than k are suppressed (bug H5)
        ReidVerdict = AssessReidentificationRisk(ValidRecords, QuasiIdentifierFields, KThreshold)
        Releasable, Suppressed = SplitByKAnonymity(ValidRecords, QuasiIdentifierFields, KThreshold)

        # 3. Store the explainable decision with the thresholds used, so it can be reproduced (M7)
        ExportVerdict = dict(ReidVerdict)
        ExportVerdict["Evidence"] = dict(ReidVerdict.get("Evidence", {}), Purpose=Purpose, Format=Format,
                                         RetentionDays=RetentionDays, KThreshold=KThreshold,
                                         Exported=len(Releasable), ExpiredExcluded=len(ExpiredIds),
                                         Suppressed=len(Suppressed))
        RecordPolicyDecision(Connection, "EXPORT", ExportVerdict, ActiveUser["Username"])

    RecordAuditEvent(
        ActorUsername=ActiveUser["Username"],
        ActorRole=ActiveUser["Role"],
        ActionType="EXPORT_REQUEST",
        Decision="ALLOW",
        DetailsDict={
            "Purpose": Purpose,
            "Format": Format,
            "TotalExported": len(Releasable),
            "ExpiredCount": len(ExpiredIds),
            "SuppressedCount": len(Suppressed),
            "ReidVerdict": ReidVerdict["Decision"]
        }
    )

    return {
        "Purpose": Purpose,
        "TotalRecords": len(Releasable),
        "ExpiredRecordsExcluded": len(ExpiredIds),
        "SuppressedCount": len(Suppressed),
        "Policy": {"RetentionDays": RetentionDays, "KThreshold": KThreshold},
        "ReidentificationRisk": ReidVerdict,
        "SanitizedData": Releasable
    }


def SafeCsvValue(Value):
    # Spreadsheet apps execute cells starting with these characters as formulas (CSV injection)
    Text = "" if Value is None else str(Value)
    return "'" + Text if Text[:1] in ("=", "+", "-", "@", "\t", "\r") else Text


def ExportToCsv(ExportResult):
    Buffer = io.StringIO()
    Writer = csv.writer(Buffer, lineterminator="\n")
    Writer.writerow(ExportColumns)
    for RowItem in ExportResult["SanitizedData"]:
        Writer.writerow([SafeCsvValue(RowItem.get(Column)) for Column in ExportColumns])
    return Buffer.getvalue()
