# Topic: Identity Proofing Enrolment De-duplication and Proof of Liveness Guard
# Keywords/Synonyms: De-duplication, Proof of Liveness, Biometrics, Enrolment, Natural Person
# Cloud, Pillar & Subject: AWS | Pillar-01-IAM | Subject-03-FATF-Digital-ID
# Linked Notes: Subject-03 -> Notes [2]

import hashlib
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
REGISTERED_BIOMETRIC_HASHES = set()

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "StoreEnrolmentHashLock",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/enrolment/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account rejected: {account}")
    return account

def verify_enrolment_liveness_and_dedup(entity_type: str, liveness_score: float, biometric_seed: str, ssm_client=None):
    verify_account_lock()
    if entity_type.lower() != "natural_person":
        raise ValueError("FATF Digital ID Scope Violation: Only Natural Persons permitted")
    if liveness_score < 0.95:
        raise ValueError(f"Spoof attack blocked: Proof of Liveness score {liveness_score} below 0.95")
    bio_hash = hashlib.sha256(biometric_seed.encode("utf-8")).hexdigest()
    if bio_hash in REGISTERED_BIOMETRIC_HASHES:
        raise ValueError("De-duplication lock: Duplicate biometric identity detected")
    REGISTERED_BIOMETRIC_HASHES.add(bio_hash)
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = f"/fatf/enrolment/{bio_hash[:12]}"
    try:
        client.put_parameter(Name=param_name, Value=bio_hash, Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"enrolment": "VERIFIED", "bio_hash": bio_hash[:16]}
    except ClientError as exc:
        raise RuntimeError(f"Enrolment save error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None):
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    for res_type, res_id in reversed(CREATED_RESOURCES):
        if res_type == "ssm":
            try:
                client.delete_parameter(Name=res_id)
            except ClientError:
                pass
    CREATED_RESOURCES.clear()
    REGISTERED_BIOMETRIC_HASHES.clear()
    return True
