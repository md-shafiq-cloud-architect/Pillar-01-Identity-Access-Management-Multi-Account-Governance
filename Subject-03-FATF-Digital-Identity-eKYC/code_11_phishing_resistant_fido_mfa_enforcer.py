# Topic: Phishing-Resistant FIDO2/WebAuthn MFA Enforcer Against Credential Stuffing
# Keywords/Synonyms: Phishing-Resistant MFA, FIDO2, WebAuthn, Credential Stuffing, Verizon DBIR
# Cloud, Pillar & Subject: AWS | Pillar-01-IAM | Subject-03-FATF-Digital-ID
# Linked Notes: Subject-03 -> Notes [4]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
WEAK_AUTH_METHODS = {"PASSWORD_ONLY", "SMS_OTP", "EMAIL_OTP"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforcePhishingResistantMFAPolicy",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/mfa/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def enforce_phishing_resistant_mfa(auth_method: str, origin_bound: bool, ssm_client=None):
    verify_account_lock()
    if auth_method.upper() in WEAK_AUTH_METHODS or not origin_bound:
        raise ValueError(f"Phishing vulnerability blocked: {auth_method} lacks cryptographic origin binding")
    if auth_method.upper() not in {"FIDO2_WEBAUTHN", "PKI_HARDWARE_TOKEN"}:
        raise ValueError(f"Unsupported MFA protocol: {auth_method}")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/mfa/enforced-protocol"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"method": auth_method.upper()}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"mfa_status": "PHISHING_RESISTANT_ACTIVE", "method": auth_method.upper()}
    except ClientError as exc:
        raise RuntimeError(f"MFA policy write failed: {exc.response['Error']['Code']}") from exc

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
