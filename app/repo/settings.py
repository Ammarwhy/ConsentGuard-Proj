"""Runtime policy thresholds stored in the SystemSettings table (changeable by an admin, every change audited)."""

from app import config


def GetPolicySettings(Connection):
    # Returns (RetentionDays, KThreshold), falling back to the configured defaults
    Values = {Row["ConfigKey"]: Row["ConfigValue"] for Row in Connection.execute(
        "SELECT ConfigKey, ConfigValue FROM SystemSettings WHERE ConfigKey IN ('RetentionDays', 'KThreshold')"
    ).fetchall()}
    RetentionDays = int(Values.get("RetentionDays", config.DefaultRetentionDays))
    KThreshold = int(Values.get("KThreshold", config.DefaultKThreshold))
    return RetentionDays, KThreshold
