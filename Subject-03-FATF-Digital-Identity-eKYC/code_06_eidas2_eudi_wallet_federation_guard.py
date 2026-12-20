# Topic: eIDAS 2.0 EUDI Wallet and GOV.UK Wallet Portability Federation Guard
# Keywords/Synonyms: eIDAS 2.0, EUDI Wallet, GOV.UK Wallet, Federation, Interoperability, ISO 29115
# Cloud, Pillar & Subject: AWS | Pillar-01-IAM | Subject-03-FATF-Digital-ID
# Linked Notes: Subject-03 -> Notes [2]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
TRUSTED_FEDERATIONS = {"EIDAS_2_0_EUDI_WALLET", "GOV_UK_WALLET_DVS", "ISO_IEC_29115"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "StoreFederationTokenMetadata",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/federation/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def validate_wallet_federation(framework: str, eidas_loa: str, ssm_client=None):
    verify_account_lock()
    if framework not in TRUSTED_FEDERATIONS:
        raise ValueError(f"Untrusted federation framework blocked: {framework}")
    if eidas_loa.upper() not in {"SUBSTANTIAL", "HIGH"}:
        raise ValueError(f"Insufficient eIDAS Level of Assurance: {eidas_loa}")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/federation/verified-wallet"
    payload = json.dumps({"framework": framework, "loa": eidas_loa.upper()})
    try:
        client.put_parameter(Name=param_name, Value=payload, Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"interoperability": "GRANTED", "framework": framework, "loa": eidas_loa.upper()}
    except ClientError as exc:
        raise RuntimeError(f"Federation parameter failed: {exc.response['Error']['Code']}") from exc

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
