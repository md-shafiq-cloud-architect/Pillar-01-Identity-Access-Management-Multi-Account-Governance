# Topic: Non-Face-to-Face Onboarding Dynamic Risk Scoring Engine (FATF Rec 10)
# Keywords/Synonyms: Non-face-to-face, Remote Onboarding, Standard Risk, Lower Risk, FATF Rec 10
# Cloud, Pillar & Subject: AWS | Pillar-01-IAM | Subject-03-FATF-Digital-ID
# Linked Notes: Subject-03 -> Notes [3]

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
            "Sid": "WriteNonFTFRiskClassification",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/onboarding/risk/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account check failed: {account}")
    return account

def classify_non_ftf_onboarding(reliable_independent_id: bool, assurance_tier: int, ssm_client=None):
    verify_account_lock()
    if not reliable_independent_id or assurance_tier < 2:
        raise ValueError("Non-face-to-face onboarding blocked: Lacks reliable independent Digital ID")
    risk_bucket = "LOWER_RISK" if assurance_tier == 3 else "STANDARD_RISK"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/onboarding/risk/classification"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"bucket": risk_bucket}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"onboarding_mode": "NON_FACE_TO_FACE", "risk_classification": risk_bucket}
    except ClientError as exc:
        raise RuntimeError(f"Risk classification write failed: {exc.response['Error']['Code']}") from exc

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
