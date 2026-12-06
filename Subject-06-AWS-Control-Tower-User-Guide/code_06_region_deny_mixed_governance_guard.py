# Topic: Region Deny & Mixed Governance Guard
# Keywords: AWS-GR_REGION_DENY, CT.MULTISERVICE.PV.1, Mixed Governance Drift
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [1, 7, 11, 12, 34]
import os, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["controltower:ListLandingZones", "controltower:GetLandingZone", "controltower:ListEnabledBaselines"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("Region deny guard requires Management Account context.")

def check_mixed_governance_drift():
    ct = boto3.client("controltower")
    lzs = ct.list_landing_zones().get("landingZones", [])
    if not lzs:
        raise RuntimeError("No active Control Tower Landing Zone found.")
    lz_detail = ct.get_landing_zone(landingZoneIdentifier=lzs[0]["arn"])["landingZone"]
    governed = set(lz_detail.get("manifest", {}).get("governedRegions", []))
    drift_status = lz_detail.get("driftStatus", {}).get("status", "UNKNOWN")
    paginator = ct.get_paginator("list_enabled_baselines")
    out_of_sync_ous = []
    for page in paginator.paginate():
        for b in page.get("enabledBaselines", []):
            if b.get("statusSummary", {}).get("status") != "SUCCEEDED":
                out_of_sync_ous.append(b["targetIdentifier"])
    return {
        "LandingZoneDrift": drift_status,
        "GovernedRegions": sorted(list(governed)),
        "MixedGovernanceRiskOUs": out_of_sync_ous,
        "ActionRequired": "Run Re-register OU if regions changed" if out_of_sync_ous else "NONE"
    }

def validate_region_deny_control_arn(region_code, scope="LANDING_ZONE"):
    if scope == "LANDING_ZONE":
        return f"arn:aws:controltower:{region_code}::control/AWS-GR_REGION_DENY"
    return f"arn:aws:controltower:{region_code}::control/CT.MULTISERVICE.PV.1"

def cleanup_resources():
    CREATED_RESOURCES.clear()

# --- Uniform Architect Audit Contract ---
if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("EXPECTED_ACCT") or globals().get("EXPECTED_ACCOUNT") or "123456789012"

if "LEAST_PRIVILEGE_POLICY" not in globals():
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
    }

def _uniform_verify_account_lock(sts_client=None):
    import boto3
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if EXPECTED_ACCOUNT_ID and acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked rogue AWS account: {acct} != {EXPECTED_ACCOUNT_ID}")
    return acct

verify_account_lock = _uniform_verify_account_lock

if __name__ == "__main__":
    try:
        verify_account_lock()
        report = check_mixed_governance_drift()
        report["GlobalRegionDenyControl"] = validate_region_deny_control_arn("us-east-1", "LANDING_ZONE")
        report["OURegionDenyControl"] = validate_region_deny_control_arn("us-east-1", "OU")
        print(json.dumps(report, indent=2))
    finally:
        cleanup_resources()
