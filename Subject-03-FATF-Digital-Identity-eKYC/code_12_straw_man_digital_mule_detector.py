# Topic: Straw Man and Digital Money Mule Device-Switch Detector (FATF Box 2)
# Keywords/Synonyms: Straw Man, Digital Mule, Sweden Box 2, Device Switch, Account Takeover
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
            "Sid": "QuarantineDigitalMuleSession",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/mule-detector/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account check failed: {account}")
    return account

def detect_straw_man_mule(enrolment_device_id: str, active_device_id: str, minutes_since_enrol: int, ssm_client=None):
    verify_account_lock()
    if enrolment_device_id != active_device_id and minutes_since_enrol < 1440:
        raise ValueError("FATF Box 2 Straw Man Alert: Immediate post-enrolment device handover blocked")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/mule-detector/session-check"
    payload = json.dumps({"device": active_device_id, "minutes_elapsed": minutes_since_enrol})
    try:
        client.put_parameter(Name=param_name, Value=payload, Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"mule_risk": "CLEAR", "verified_device": active_device_id}
    except ClientError as exc:
        raise RuntimeError(f"Mule detector write error: {exc.response['Error']['Code']}") from exc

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
