# Topic: Biometric False-Rejection Fairness and Non-Exclusion Fallback Audit
# Keywords/Synonyms: Biometric Bias, Financial Exclusion, Fallback Verification, False Rejection
# Cloud, Pillar & Subject: AWS | Pillar-01-IAM | Subject-03-FATF-Digital-ID
# Linked Notes: Subject-03 -> Notes [4, 5]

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
            "Sid": "LogBiometricFallbackAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/biometric-fairness/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def audit_biometric_fallback(biometric_failed: bool, alternative_path_available: bool, fallback_assurance_met: bool, ssm_client=None):
    verify_account_lock()
    if biometric_failed and not alternative_path_available:
        raise ValueError("Financial Exclusion Violation: Alternative verification path mandatory on biometric error")
    if biometric_failed and not fallback_assurance_met:
        raise ValueError("Assurance Violation: Fallback path failed required verification standard")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/biometric-fairness/audit"
    payload = json.dumps({"biometric_failed": biometric_failed, "fallback_used": biometric_failed})
    try:
        client.put_parameter(Name=param_name, Value=payload, Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"fairness_audit": "COMPLIANT", "exclusion_prevented": biometric_failed}
    except ClientError as exc:
        raise RuntimeError(f"Biometric audit error: {exc.response['Error']['Code']}") from exc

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
