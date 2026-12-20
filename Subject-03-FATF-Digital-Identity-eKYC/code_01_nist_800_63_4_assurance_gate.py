# Topic: NIST SP 800-63-4 IAL/AAL/FAL Assurance Gate
# Keywords/Synonyms: NIST 800-63-4, IAL, AAL, FAL, Digital Identity, eKYC
# Cloud, Pillar & Subject: AWS | Pillar-01-IAM | Subject-03-FATF-Digital-ID
# Linked Notes: Subject-03 -> Notes [1]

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
            "Sid": "EnforceNISTAssuranceMetadata",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/digital-id/nist/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_nist_800_63_4_gate(ial: int, aal: int, fal: int, ssm_client=None):
    verify_account_lock()
    if ial < 2 or aal < 2 or fal < 2:
        raise ValueError("NIST SP 800-63-4 violation: Minimum IAL2/AAL2/FAL2 required for remote eKYC")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/digital-id/nist/assurance-gate"
    payload = json.dumps({"standard": "NIST-SP-800-63-4", "IAL": ial, "AAL": aal, "FAL": fal})
    try:
        client.put_parameter(Name=param_name, Value=payload, Type="String", Overwrite=True)
        if ("ssm", param_name) not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(("ssm", param_name))
        return {"status": "APPROVED", "policy": LEAST_PRIVILEGE_POLICY["Version"], "levels": [ial, aal, fal]}
    except ClientError as exc:
        raise RuntimeError(f"SSM gate write failed: {exc.response['Error']['Code']}") from exc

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
