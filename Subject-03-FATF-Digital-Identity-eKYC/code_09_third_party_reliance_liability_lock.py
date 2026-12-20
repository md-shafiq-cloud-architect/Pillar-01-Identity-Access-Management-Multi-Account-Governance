# Topic: FATF Rec 17 Third-Party IDSP Reliance and Ultimate Liability Lock
# Keywords/Synonyms: FATF Rec 17, Third-Party Reliance, IDSP, Ultimate Liability, Outsourcing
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
            "Sid": "EnforceRec17LiabilityContract",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/rec17/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: {account}")
    return account

def verify_third_party_reliance(idsp_regulated: bool, instant_cdd_access: bool, bank_retains_liability: bool, ssm_client=None):
    verify_account_lock()
    if not idsp_regulated or not instant_cdd_access:
        raise ValueError("FATF Rec 17 Violation: Unregulated IDSP or delayed CDD data access")
    if not bank_retains_liability:
        raise ValueError("FATF Rec 17 Violation: Regulated bank cannot offload legal CDD liability")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/rec17/reliance-attestation"
    payload = json.dumps({"regulated": idsp_regulated, "liability_owner": "PRIMARY_REGULATED_ENTITY"})
    try:
        client.put_parameter(Name=param_name, Value=payload, Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"rec17_reliance": "COMPLIANT", "liability": "RETAINED_BY_BANK"}
    except ClientError as exc:
        raise RuntimeError(f"Rec 17 attestation error: {exc.response['Error']['Code']}") from exc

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
