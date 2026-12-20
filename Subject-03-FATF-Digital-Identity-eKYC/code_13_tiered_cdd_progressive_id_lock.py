# Topic: Tiered CDD Transaction Cap and Progressive Identity Upgrade (FATF June 2025)
# Keywords/Synonyms: Tiered CDD, Progressive Identity, Financial Inclusion, Box 3, FATF June 2025
# Cloud, Pillar & Subject: AWS | Pillar-01-IAM | Subject-03-FATF-Digital-ID
# Linked Notes: Subject-03 -> Notes [5]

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
            "Sid": "ManageTieredCDDLimits",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/financial-inclusion/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def evaluate_tiered_progressive_cdd(ial_level: int, aal_level: int, tx_amount_usd: float, verified_history_months: int, ssm_client=None):
    verify_account_lock()
    if aal_level < 2:
        raise ValueError("FATF Inclusion Rule: Strong authentication (AAL>=2) mandatory even for Tier-1 accounts")
    effective_tier = "FULL_ACCOUNT" if (ial_level >= 2 or verified_history_months >= 6) else "TIER_1_LIMITED"
    if effective_tier == "TIER_1_LIMITED" and tx_amount_usd > 500.0:
        raise ValueError("Tiered CDD Cap Exceeded: Lower-IAL account limited to $500 until Progressive ID matures")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/financial-inclusion/tier-status"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"tier": effective_tier}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"account_tier": effective_tier, "approved_amount": tx_amount_usd}
    except ClientError as exc:
        raise RuntimeError(f"Tiered CDD save error: {exc.response['Error']['Code']}") from exc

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
