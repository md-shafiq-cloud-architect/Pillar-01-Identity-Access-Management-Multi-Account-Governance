# Topic: Ongoing Due Diligence Transaction Monitor via Geolocation and Device ID
# Keywords/Synonyms: Ongoing Due Diligence, Geolocation, Device ID, FATF Rec 10d, Multi-Account
# Cloud, Pillar & Subject: AWS | Pillar-01-IAM | Subject-03-FATF-Digital-ID
# Linked Notes: Subject-03 -> Notes [3]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
SANCTIONED_COUNTRIES = {"KP", "IR", "SY"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PublishOngoingCDDTelemetry",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/ongoing-cdd/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def monitor_ongoing_cdd_telemetry(country_code: str, device_id: str, linked_accounts: int, ssm_client=None):
    verify_account_lock()
    if country_code.upper() in SANCTIONED_COUNTRIES:
        raise ValueError(f"FATF Rec 10(d) Block: High-risk sanctioned geolocation {country_code}")
    if not device_id or linked_accounts > 2:
        raise ValueError("Smurfing alert: Single Device ID controlling excessive accounts")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/ongoing-cdd/telemetry"
    payload = json.dumps({"country": country_code.upper(), "device_id": device_id, "accounts": linked_accounts})
    try:
        client.put_parameter(Name=param_name, Value=payload, Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"ongoing_cdd": "PASS", "device_id": device_id}
    except ClientError as exc:
        raise RuntimeError(f"Ongoing CDD save error: {exc.response['Error']['Code']}") from exc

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
