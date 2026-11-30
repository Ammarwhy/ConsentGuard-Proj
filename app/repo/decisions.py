"""
Policy decision records (bug M7).
Every explainable verdict (submission consent check, export, erasure, retention purge) is stored with its
rule name, reason, evidence, thresholds and engine version, so a reviewer can reproduce the decision.
"""

import json
from datetime import datetime, timezone

from app.repo.database import DbSession


def RecordPolicyDecision(Connection, ActionType, Verdict, ActorUsername):
    # Written inside the caller's transaction so the decision and the action it explains commit together
    Connection.execute("""
        INSERT INTO PolicyDecisions (ActionType, Decision, RuleName, Reason, EvidenceJson, EngineVersion, CreatedAt, ActorUsername)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        ActionType,
        Verdict["Decision"],
        Verdict["RuleName"],
        Verdict["Reason"],
        json.dumps(Verdict.get("Evidence", {}), sort_keys=True),
        Verdict["EngineVersion"],
        datetime.now(timezone.utc).isoformat(),
        ActorUsername
    ))


def ListPolicyDecisions(ActionType=None, Decision=None, Limit=100, PathToDb=None):
    # One fixed query: a filter left as None matches everything. All values are bound parameters.
    with DbSession(PathToDb) as Connection:
        Rows = Connection.execute("""
            SELECT DecisionId, ActionType, Decision, RuleName, Reason, EvidenceJson, EngineVersion, CreatedAt, ActorUsername
            FROM PolicyDecisions
            WHERE (? IS NULL OR ActionType = ?) AND (? IS NULL OR Decision = ?)
            ORDER BY DecisionId DESC
            LIMIT ?
        """, (ActionType, ActionType, Decision, Decision, Limit)).fetchall()

    Decisions = []
    for Row in Rows:
        Item = dict(Row)
        Item["Evidence"] = json.loads(Item.pop("EvidenceJson") or "{}")
        Decisions.append(Item)
    return Decisions
