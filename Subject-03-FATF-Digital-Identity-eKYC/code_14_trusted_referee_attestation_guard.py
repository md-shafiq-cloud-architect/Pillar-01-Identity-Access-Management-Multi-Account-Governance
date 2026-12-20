# Topic: Trusted Referee Equal-Assurance Attestation Guard for Undocumented Applicants
# Keywords/Synonyms: Trusted Referee, NIST 800-63A, Financial Inclusion, Undocumented ID, Attestation
# Cloud, Pillar & Subject: AWS | Pillar-01-IAM | Subject-03-FATF-Digital-ID
# Linked Notes: Subject-03 -> Notes [5]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
APPROVED_REFEREE_ROLES = {"LOCAL_OFFICIAL", "JUDGE", "EMPLOYER", "LAWYER", "COMMUNITY_LEADER"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "RecordTrustedRefereeAttestation",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/referee/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def verify_trusted_referee_attestation(referee_role: str, referee_ial: int, target_applicant_ial: int, ssm_client=None):
    verify_account_lock()
    if referee_role.upper() not in APPROVED_REFEREE_ROLES:
        raise ValueError(f"Unauthorized Trusted Referee role: {referee_role}")
    if referee_ial < target_applicant_ial:
        raise ValueError("NIST Rule Violation: Referee IAL must be equal to or higher than applicant target IAL")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/referee/attestation"
    payload = json.dumps({"role": referee_role.upper(), "referee_ial": referee_ial})
    try:
        client.put_parameter(Name=param_name, Value=payload, Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"attestation": "VALID", "referee_role": referee_role.upper()}
    except ClientError as exc:
        raise RuntimeError(f"Referee attestation error: {exc.response['Error']['Code']}") from exc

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
