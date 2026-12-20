# Topic: Cryptographic Credential Binding (FIDO/PKI) and Instant Revocation Engine
# Keywords/Synonyms: FIDO Passkey, PKI Binding, Credential Revocation, Lifecycle Management
# Cloud, Pillar & Subject: AWS | Pillar-01-IAM | Subject-03-FATF-Digital-ID
# Linked Notes: Subject-03 -> Notes [2]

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
            "Sid": "ManageCredentialBindingSecrets",
            "Effect": "Allow",
            "Action": ["secretsmanager:CreateSecret", "secretsmanager:DeleteSecret"],
            "Resource": "arn:aws:secretsmanager:*:*:secret:fatf/fido/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: {account}")
    return account

def bind_and_manage_credential(credential_type: str, public_key_pem: str, compromised: bool = False, sm_client=None):
    verify_account_lock()
    if credential_type not in {"FIDO_PASSKEY", "PKI_SMARTCARD"}:
        raise ValueError(f"Weak binding mechanism rejected: {credential_type}")
    if "PUBLIC KEY" not in public_key_pem:
        raise ValueError("Invalid cryptographic public key format")
    client = sm_client or boto3.client("secretsmanager", region_name=AWS_REGION)
    secret_name = "fatf/fido/bound-credential"
    if compromised:
        cleanup_resources(client)
        return {"status": "REVOKED_IMMEDIATELY", "reason": "Compromised credential purged"}
    try:
        resp = client.create_secret(Name=secret_name, SecretString=public_key_pem)
        CREATED_RESOURCES.append(("secret", resp["ARN"]))
        return {"status": "BOUND", "arn": resp["ARN"], "type": credential_type}
    except ClientError as exc:
        raise RuntimeError(f"Secret binding error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(sm_client=None):
    client = sm_client or boto3.client("secretsmanager", region_name=AWS_REGION)
    for res_type, res_id in reversed(CREATED_RESOURCES):
        if res_type == "secret":
            try:
                client.delete_secret(SecretId=res_id, ForceDeleteWithoutRecovery=True)
            except ClientError:
                pass
    CREATED_RESOURCES.clear()
    return True
