# Topic: FATF Figure 1 Three-Question Digital ID CDD Decision Engine
# Keywords/Synonyms: FATF Rec 10, Figure 1, Government Authorised, Assurance Level, ML/TF Risk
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
            "Sid": "StoreFATFDecisionAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/cdd/decision/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def evaluate_fatf_three_questions(gov_authorized: bool, assurance_known: bool, risk_appropriate: bool, ssm_client=None):
    verify_account_lock()
    if not gov_authorized and not assurance_known:
        raise ValueError("FATF Figure 1 Block: Unapproved Digital ID with unknown assurance level rejected")
    if not risk_appropriate:
        raise ValueError("FATF Figure 1 Block: Assurance level insufficient for ML/TF risk profile")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/cdd/decision/latest"
    decision = {"gov_authorized": gov_authorized, "assurance_known": assurance_known, "risk_appropriate": risk_appropriate}
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(decision), Type="String", Overwrite=True)
        if ("ssm", param_name) not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(("ssm", param_name))
        return {"cdd_status": "ELIGIBLE_STANDARD_OR_LOWER_RISK", "audit_param": param_name}
    except ClientError as exc:
        raise RuntimeError(f"Decision log error: {exc.response['Error']['Code']}") from exc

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
