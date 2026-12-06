# Topic: Decommission Precheck & Orphan Scanner
# Keywords: DeleteLandingZone, BackupBaseline Check, Orphan StackSets & SCPs
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [28, 29, 36]
import os, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["controltower:ListEnabledBaselines", "cloudformation:ListStackSets", "events:ListRules", "organizations:ListPolicies"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("Decommission guard must run in the Management Account.")

def verify_decommission_prerequisites():
    ct = boto3.client("controltower")
    active_backups = []
    for page in ct.get_paginator("list_enabled_baselines").paginate():
        for b in page.get("enabledBaselines", []):
            if "BackupBaseline" in b.get("baselineIdentifier", ""):
                active_backups.append(b["targetIdentifier"])
    if active_backups:
        raise RuntimeError(f"Decommission blocked: disable BackupBaseline on OUs first: {active_backups}")
    return {"BackupBaselinesCleared": True, "ReadyForDeleteLandingZone": True}

def scan_post_decommission_orphans():
    cfn = boto3.client("cloudformation")
    ct_stacksets = [s["StackSetName"] for s in cfn.list_stack_sets(Status="ACTIVE").get("Summaries", []) if s["StackSetName"].startswith("AWSControlTower")]
    org = boto3.client("organizations")
    ct_scps = [p["Name"] for p in org.list_policies(Filter="SERVICE_CONTROL_POLICY").get("Policies", []) if p["Name"].startswith("aws-guardrails-")]
    ev = boto3.client("events")
    managed_rules = [r["Name"] for r in ev.list_rules(NamePrefix="AWSControlTowerManagedRule").get("Rules", [])]
    return {
        "RemainingStackSets": ct_stacksets,
        "RemainingGuardrailSCPs": ct_scps,
        "RemainingEventBridgeRules": managed_rules,
        "Note": "Manually delete S3 log buckets and AWSControlTowerManagedRule before fresh regional setup"
    }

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
        print(json.dumps({"Prereqs": verify_decommission_prerequisites(), "OrphanAudit": scan_post_decommission_orphans()}, indent=2))
    finally:
        cleanup_resources()
