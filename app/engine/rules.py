"""
These are the policy rules and privacy checks.
Each function check returns an explainable decision structure containing:
- Decision: 'ALLOW' or 'DENY' (or 'FLAG' for risk reviews)
- RuleName: code identifier of the rule evaluated
- Reason: clear explanation in human language
- Evidence: data points supporting the verdict
- EngineVersion: version number of the security policy
"""

from datetime import datetime, timezone

CurrentEngineVersion = "1.0.0"


def CheckConsent(SubjectConsents, RequestedPurpose, RequestedVersion=None):
    """
    Evaluates whether a subject currently has active consent for a given purpose and version.
    SubjectConsents is a list of dictionaries with:
    - Purpose
    - Status ('ACTIVE', 'WITHDRAWN' or 'SUPERSEDED')
    - ConsentVersion
    - WithdrawnAt (optional)

    The result does not depend on the order of SubjectConsents:
    1. an ACTIVE consent for the purpose decides (ALLOW, or DENY if the version differs);
    2. otherwise a WITHDRAWN consent for the purpose denies;
    3. SUPERSEDED rows (replaced by a newer version) never count on their own.
    """
    ForPurpose = [Item for Item in SubjectConsents if Item.get("Purpose") == RequestedPurpose]
    ActiveForPurpose = [Item for Item in ForPurpose if Item.get("Status") == "ACTIVE"]
    WithdrawnForPurpose = [Item for Item in ForPurpose if Item.get("Status") == "WITHDRAWN"]

    if ActiveForPurpose:
        # Normally there is one ACTIVE row; if legacy data has several, the newest one is authoritative
        Newest = max(ActiveForPurpose, key=lambda Item: (Item.get("ConsentedAt") or "", Item.get("ConsentRecordId") or 0))
        ConsentedVersion = Newest.get("ConsentVersion")
        if RequestedVersion is not None and ConsentedVersion != RequestedVersion:
            return {
                "Decision": "DENY",
                "RuleName": "R-VERSION-MISMATCH",
                "Reason": f"Subject consented under version '{ConsentedVersion}', but submission specified version '{RequestedVersion}'. Re-consent required for updated terms.",
                "Evidence": {
                    "Purpose": RequestedPurpose,
                    "ConsentedVersion": ConsentedVersion,
                    "RequestedVersion": RequestedVersion
                },
                "EngineVersion": CurrentEngineVersion
            }

        return {
            "Decision": "ALLOW",
            "RuleName": "R-CONSENT-VALID",
            "Reason": "Active consent verified for the requested purpose and version.",
            "Evidence": {
                "Purpose": RequestedPurpose,
                "ConsentVersion": ConsentedVersion
            },
            "EngineVersion": CurrentEngineVersion
        }

    if WithdrawnForPurpose:
        # Report the most recent withdrawal
        Latest = max(WithdrawnForPurpose, key=lambda Item: Item.get("WithdrawnAt") or "")
        return {
            "Decision": "DENY",
            "RuleName": "R-CONSENT-WITHDRAWN",
            "Reason": f"Subject withdrew consent on {Latest.get('WithdrawnAt', 'unknown date')}; processing is forbidden.",
            "Evidence": {
                "Purpose": RequestedPurpose,
                "ConsentVersion": Latest.get("ConsentVersion"),
                "WithdrawnAt": Latest.get("WithdrawnAt")
            },
            "EngineVersion": CurrentEngineVersion
        }

    # No usable consent for this purpose: check if they consented to a different purpose
    ActiveOtherConsents = [Item for Item in SubjectConsents if Item.get("Status") == "ACTIVE"]
    if ActiveOtherConsents:
        ConsentedPurpose = ActiveOtherConsents[0].get("Purpose")
        return {
            "Decision": "DENY",
            "RuleName": "R-PURPOSE-MISMATCH",
            "Reason": f"Subject consented for '{ConsentedPurpose}', but requested purpose is '{RequestedPurpose}'.",
            "Evidence": {
                "ConsentedPurpose": ConsentedPurpose,
                "RequestedPurpose": RequestedPurpose
            },
            "EngineVersion": CurrentEngineVersion
        }

    return {
        "Decision": "DENY",
        "RuleName": "R-NO-CONSENT",
        "Reason": f"No consent agreement found for purpose '{RequestedPurpose}'.",
        "Evidence": {
            "RequestedPurpose": RequestedPurpose
        },
        "EngineVersion": CurrentEngineVersion
    }


def CheckPurposeMatch(ConsentedPurpose, RequestedPurpose):
    if ConsentedPurpose != RequestedPurpose:
        return {
            "Decision": "DENY",
            "RuleName": "R-PURPOSE-MISMATCH",
            "Reason": f"Requested purpose '{RequestedPurpose}' does not match consented purpose '{ConsentedPurpose}'.",
            "Evidence": {
                "ConsentedPurpose": ConsentedPurpose,
                "RequestedPurpose": RequestedPurpose
            },
            "EngineVersion": CurrentEngineVersion
        }
    
    return {
        "Decision": "ALLOW",
        "RuleName": "R-PURPOSE-MATCH",
        "Reason": "Requested purpose matches the consented purpose.",
        "Evidence": {
            "ConsentedPurpose": ConsentedPurpose,
            "RequestedPurpose": RequestedPurpose
        },
        "EngineVersion": CurrentEngineVersion
    }


def CheckRetention(SubmissionTimestampStr, AllowedRetentionDays):
    try:
        SubmittedDate = datetime.fromisoformat(SubmissionTimestampStr.replace("Z", "+00:00"))
        if SubmittedDate.tzinfo is None:
            SubmittedDate = SubmittedDate.replace(tzinfo=timezone.utc)
    except ValueError:
        SubmittedDate = datetime.strptime(SubmissionTimestampStr, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    
    NowUtc = datetime.now(timezone.utc)
    RecordAgeInDays = (NowUtc - SubmittedDate).days
    
    if RecordAgeInDays > AllowedRetentionDays:
        return {
            "Decision": "DENY",
            "RuleName": "R-RETENTION-EXPIRED",
            "Reason": f"Record is {RecordAgeInDays} days old, exceeding the retention limit of {AllowedRetentionDays} days.",
            "Evidence": {
                "SubmissionTimestamp": SubmissionTimestampStr,
                "RecordAgeDays": RecordAgeInDays,
                "RetentionThresholdDays": AllowedRetentionDays
            },
            "EngineVersion": CurrentEngineVersion
        }
    
    return {
        "Decision": "ALLOW",
        "RuleName": "R-RETENTION-VALID",
        "Reason": f"Record age ({RecordAgeInDays} days) is within the {AllowedRetentionDays} day retention limit.",
        "Evidence": {
            "RecordAgeDays": RecordAgeInDays,
            "RetentionThresholdDays": AllowedRetentionDays
        },
        "EngineVersion": CurrentEngineVersion
    }


def AssessReidentificationRisk(RecordsList, QuasiIdentifierFields, KThreshold=3):
    if not RecordsList:
        return {
            "Decision": "ALLOW",
            "RuleName": "R-REID-EMPTY",
            "Reason": "No records to evaluate.",
            "Evidence": {},
            "EngineVersion": CurrentEngineVersion
        }
    
    # Count occurrences of each combination of quasi-identifiers
    CombinationCounts = {}
    for RecordItem in RecordsList:
        # Build a tuple key from the values of the quasi-identifier fields
        KeyTuple = tuple(str(RecordItem.get(FieldKey, "")) for FieldKey in QuasiIdentifierFields)
        CombinationCounts[KeyTuple] = CombinationCounts.get(KeyTuple, 0) + 1
    
    # Identify combinations that fail k-anonymity
    RiskyBuckets = []
    for KeyTuple, TotalInGroup in CombinationCounts.items():
        if TotalInGroup < KThreshold:
            BucketDetails = dict(zip(QuasiIdentifierFields, KeyTuple))
            BucketDetails["GroupSize"] = TotalInGroup
            RiskyBuckets.append(BucketDetails)
    
    if RiskyBuckets:
        return {
            "Decision": "FLAG",
            "RuleName": "R-REID-RISK",
            "Reason": f"Found {len(RiskyBuckets)} group(s) with fewer than {KThreshold} records, posing re-identification risk.",
            "Evidence": {
                "QuasiIdentifiers": QuasiIdentifierFields,
                "KThreshold": KThreshold,
                "RiskyGroupsCount": len(RiskyBuckets),
                "SampleRiskyGroups": RiskyBuckets[:5]
            },
            "EngineVersion": CurrentEngineVersion
        }
    
    return {
        "Decision": "ALLOW",
        "RuleName": "R-REID-SAFE",
        "Reason": f"All record groups satisfy k-anonymity with at least {KThreshold} members per group.",
        "Evidence": {
            "TotalRecords": len(RecordsList),
            "KThreshold": KThreshold
        },
        "EngineVersion": CurrentEngineVersion
    }


# Single source of truth for role-based access control (FR-5). The API enforces it on every route.
#   VIEW     list pseudonymised submissions        CONSENT  record / withdraw consent
#   SUBMIT   submit or import research data        EXPORT   sanitized export / report
#   HISTORY  view policy decision history          DELETE   subject erasure, retention purge
#   CONFIG   change thresholds, publish versions   AUDIT    read and verify the audit log
RolePermissions = {
    "Admin": ["VIEW", "CONSENT", "SUBMIT", "EXPORT", "HISTORY", "DELETE", "CONFIG", "AUDIT"],
    "Operator": ["VIEW", "CONSENT", "SUBMIT", "EXPORT", "HISTORY"],
    "Viewer": ["VIEW"]
}


def CheckRolePermission(UserRole, RequiredAction):
    PermittedActions = RolePermissions.get(UserRole, [])
    
    if RequiredAction not in PermittedActions:
        return {
            "Decision": "DENY",
            "RuleName": "R-ROLE-DENIED",
            "Reason": f"Role '{UserRole}' does not have permission to perform action '{RequiredAction}'.",
            "Evidence": {
                "UserRole": UserRole,
                "RequiredAction": RequiredAction
            },
            "EngineVersion": CurrentEngineVersion
        }
    
    return {
        "Decision": "ALLOW",
        "RuleName": "R-ROLE-GRANTED",
        "Reason": f"Role '{UserRole}' is authorized for action '{RequiredAction}'.",
        "Evidence": {
            "UserRole": UserRole,
            "RequiredAction": RequiredAction
        },
        "EngineVersion": CurrentEngineVersion
    }


def SplitByKAnonymity(RecordsList, QuasiIdentifierFields, KThreshold):
    """
    Splits records into (Releasable, Suppressed). A record is suppressed when fewer than KThreshold
    records share its quasi-identifier combination, because releasing it could identify the person (bug H5).
    """
    GroupSizes = {}
    for RecordItem in RecordsList:
        KeyTuple = tuple(str(RecordItem.get(FieldKey, "")) for FieldKey in QuasiIdentifierFields)
        GroupSizes[KeyTuple] = GroupSizes.get(KeyTuple, 0) + 1

    Releasable, Suppressed = [], []
    for RecordItem in RecordsList:
        KeyTuple = tuple(str(RecordItem.get(FieldKey, "")) for FieldKey in QuasiIdentifierFields)
        (Releasable if GroupSizes[KeyTuple] >= KThreshold else Suppressed).append(RecordItem)
    return Releasable, Suppressed


# What an operator should do after each rule fires. Shown on the dashboard with every decision.
RecommendedActions = {
    "R-CONSENT-VALID": "No action needed. Processing is covered by active consent.",
    "R-CONSENT-WITHDRAWN": "Stop processing this subject. Request new consent before submitting again.",
    "R-VERSION-MISMATCH": "Ask the subject to re-consent under the current version, or submit under the version they agreed to.",
    "R-PURPOSE-MISMATCH": "Only use the data for the consented purpose, or obtain consent for the new purpose.",
    "R-NO-CONSENT": "Record the subject's consent before submitting data.",
    "R-RETENTION-EXPIRED": "Run the retention purge to delete records past the retention window.",
    "R-RETENTION-VALID": "No action needed.",
    "R-REID-RISK": "Small groups were suppressed from the export. Generalise quasi-identifiers or collect more records before re-exporting.",
    "R-REID-SAFE": "No action needed. All exported groups meet the k-anonymity threshold.",
    "R-REID-EMPTY": "No records matched this purpose.",
    "R-ROLE-DENIED": "Ask an administrator for the required role if this access is legitimate.",
    "R-ROLE-GRANTED": "No action needed.",
    "R-ERASURE-COMPLETED": "No action needed. The subject's data has been deleted and consent withdrawn.",
    "R-RETENTION-PURGED": "No action needed. Expired records were deleted.",
}

SeverityByDecision = {"DENY": "HIGH", "FLAG": "MEDIUM", "ALLOW": "INFO"}


def DescribeOutcome(RuleName, Decision):
    # Severity and recommended action for a decision, so every result is explainable and actionable
    return {
        "Severity": SeverityByDecision.get(Decision, "INFO"),
        "RecommendedAction": RecommendedActions.get(RuleName, "Review the decision evidence."),
    }
