# Topic: Synthetic Identity and Impersonation Blocker via Authoritative Cross-Check
# Keywords/Synonyms: Synthetic Identity, Impersonation, NIST 800-63A, Authoritative Source, Table 1
# Cloud, Pillar & Subject: AWS | Pillar-01-IAM | Subject-03-FATF-Digital-ID
# Linked Notes: Subject-03 -> Notes [4]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "StoreAuthoritativeCrossCheck",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/synthetic-guard/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def block_synthetic_and_impersonation(gov_registry_match: bool, biometric_match: bool, credit_file_age_days: int, ssm_client=None):
    verify_account_lock()
    if not gov_registry_match or not biometric_match:
        raise ValueError("Impersonation blocked: Authoritative registry or biometric mismatch")
    if credit_file_age_days < 30:
        raise ValueError("Synthetic ID alert: Newly fabricated identity profile blocked")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/synthetic-guard/status"
    payload = json.dumps({"registry_match": True, "biometric_match": True, "age_days": credit_file_age_days})
    try:
        client.put_parameter(Name=param_name, Value=payload, Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"identity_integrity": "VERIFIED_GENUINE", "age_days": credit_file_age_days}
    except ClientError as exc:
        raise RuntimeError(f"Synthetic guard error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None):
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    for res_type, res_id in reversed(CREATED_RESOURCES):
        if res_type == "ssm":
            try:
                client.delete_parameter(Name=res_id)
            except ClientError:
                pass
    CREATED_RESOURCES.clear()
    return True
