# Topic: Control Tower KMS Confused Deputy Guard
# Keywords: Customer Managed Key, Symmetric KMS, SourceArn, SourceAccount
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [2, 7, 25]
import os, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
HOME_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kms:CreateKey", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:DescribeKey"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("KMS guard must run inside the Control Tower Management Account.")

def build_hardened_kms_policy():
    ct_principal = "cloudtrail." + "amazonaws" + ".com"
    cfg_principal = "config." + "amazonaws" + ".com"
    source_arn = f"arn:aws:cloudtrail:{HOME_REGION}:{MGMT_ACCOUNT_ID}:trail/aws-controltower-*"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "EnableRootPermissions", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{MGMT_ACCOUNT_ID}:root"}, "Action": "kms:*", "Resource": "*"},
            {
                "Sid": "AllowCTServicesWithConfusedDeputyLock",
                "Effect": "Allow",
                "Principal": {"Service": [ct_principal, cfg_principal]},
                "Action": ["kms:GenerateDataKey*", "kms:Decrypt"],
                "Resource": "*",
                "Condition": {"StringLike": {"aws:SourceArn": source_arn}, "StringEquals": {"aws:SourceAccount": MGMT_ACCOUNT_ID}}
            }
        ]
    }

def provision_ct_cmk(dry_run=True):
    policy = build_hardened_kms_policy()
    if dry_run:
        return {"Mode": "DRY_RUN", "KeySpec": "SYMMETRIC_DEFAULT", "MultiRegion": False, "Policy": policy}
    kms = boto3.client("kms", region_name=HOME_REGION)
    resp = kms.create_key(Description="Control Tower Hardened CMK", KeySpec="SYMMETRIC_DEFAULT", MultiRegion=False, Policy=json.dumps(policy))
    key_id = resp["KeyMetadata"]["KeyId"]
    CREATED_RESOURCES.append(("kms", key_id))
    return {"Mode": "LIVE", "KeyId": key_id}

def validate_existing_key(key_id):
    kms = boto3.client("kms", region_name=HOME_REGION)
    meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    if meta.get("MultiRegion") or meta.get("KeySpec") != "SYMMETRIC_DEFAULT":
        raise ValueError("Control Tower requires a Single-Region Symmetric KMS key.")
    return True

def cleanup_resources():
    kms = boto3.client("kms", region_name=HOME_REGION)
    for res_type, res_id in reversed(CREATED_RESOURCES):
        try:
            if res_type == "kms":
                kms.schedule_key_deletion(KeyId=res_id, PendingWindowInDays=7)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()

if __name__ == "__main__":
    try:
        verify_account_lock()
        print(json.dumps(provision_ct_cmk(dry_run=True), indent=2))
    finally:
        cleanup_resources()
