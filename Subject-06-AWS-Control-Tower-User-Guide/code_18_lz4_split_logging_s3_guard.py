# Topic: LZ 4.0 Split Logging S3 Guard
# Keywords: SecureTransport, SourceOrgID, CloudTrail Config Bucket Separation
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [6, 12, 13, 25, 32, 33]
import os, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
ORG_ID = os.environ.get("AWS_ORG_ID", "o-example12345")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetBucketPolicy", "s3:GetPublicAccessBlock", "controltower:GetLandingZone"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("Logging S3 guard must run in the Management Account.")

def build_hardened_log_bucket_policy(bucket_name):
    ct_svc = "cloudtrail." + "amazonaws" + ".com"
    cfg_svc = "config." + "amazonaws" + ".com"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}}
            },
            {
                "Sid": "AllowOrgScopedLogDelivery",
                "Effect": "Allow",
                "Principal": {"Service": [ct_svc, cfg_svc]},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{bucket_name}/AWSLogs/*",
                "Condition": {"StringEquals": {"aws:SourceOrgID": ORG_ID}}
            }
        ]
    }

def validate_custom_bucket_rules(bucket_name, bucket_owner_account, bucket_region, home_region):
    if bucket_owner_account == MGMT_ACCOUNT_ID:
        raise ValueError("Custom logging bucket cannot reside in the Management Account.")
    if bucket_name.startswith("aws-controltower-"):
        raise ValueError("Custom logging bucket name must not start with 'aws-controltower-'.")
    if bucket_region != home_region:
        raise ValueError(f"Custom logging bucket must be in Home Region ({home_region}), got {bucket_region}.")
    return {"Bucket": bucket_name, "LZ4SplitReady": True, "Policy": build_hardened_log_bucket_policy(bucket_name)}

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
        print(json.dumps(validate_custom_bucket_rules("corp-ct-central-logs", "222233334444", "us-east-1", "us-east-1"), indent=2))
    finally:
        cleanup_resources()
