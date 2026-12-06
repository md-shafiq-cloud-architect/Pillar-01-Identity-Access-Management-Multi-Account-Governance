# Topic: Control Tower Backup Baseline Governance
# Keywords: BackupBaseline, Child-to-Parent Disable Order, Backup Tags
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [28, 31, 33]
import os, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
REQUIRED_BACKUP_TAGS = [
    "aws-control-tower-backuphourly",
    "aws-control-tower-backupdaily",
    "aws-control-tower-backupweekly",
    "aws-control-tower-backupmonthly"
]
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["controltower:ListEnabledBaselines", "controltower:DisableBaseline", "organizations:ListChildren"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("Backup baseline guard must run in the Management Account.")

def enforce_child_before_parent_disable_order(parent_ou_arn, child_ou_arns):
    ct = boto3.client("controltower")
    paginator = ct.get_paginator("list_enabled_baselines")
    active_targets = set()
    for page in paginator.paginate():
        for b in page.get("enabledBaselines", []):
            if "BackupBaseline" in b.get("baselineIdentifier", ""):
                active_targets.add(b["targetIdentifier"])
    remaining_children = [c for c in child_ou_arns if c in active_targets]
    if parent_ou_arn in active_targets and remaining_children:
        raise RuntimeError(f"Blocked parent BackupBaseline disable: child OUs still active {remaining_children}")
    return {"ParentOU": parent_ou_arn, "SafeToDisableParent": True, "StandardTagKeys": REQUIRED_BACKUP_TAGS}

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
        p_ou = f"arn:aws:organizations::{MGMT_ACCOUNT_ID}:ou/o-example123/ou-exam-parent01"
        c_ous = [f"arn:aws:organizations::{MGMT_ACCOUNT_ID}:ou/o-example123/ou-exam-child01"]
        print(json.dumps(enforce_child_before_parent_disable_order(p_ou, c_ous), indent=2))
    finally:
        cleanup_resources()
