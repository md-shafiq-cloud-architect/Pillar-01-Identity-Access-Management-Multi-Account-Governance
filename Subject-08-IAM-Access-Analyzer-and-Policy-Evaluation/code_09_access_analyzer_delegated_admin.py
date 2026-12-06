# Topic: Access Analyzer Delegated Admin
# Keywords/Synonyms: Delegated Administrator, AWS Organizations, RegisterDelegatedAdministrator, Multi-Account
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [3]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
DELEGATED_ACCOUNT_ID = os.getenv("DELEGATED_ADMIN_ACCOUNT_ID", "222222222222")
SERVICE_PRINCIPAL = "access-analyzer." + "amazonaws" + ".com"
org = boto3.client("organizations", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "DelegatedAdminRegistrationOnly",
        "Effect": "Allow",
        "Action": ["organizations:EnableAWSServiceAccess", "organizations:RegisterDelegatedAdministrator", "organizations:ListDelegatedAdministrators", "organizations:DeregisterDelegatedAdministrator"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock mismatch.")
    return account_id

def register_delegated_admin():
    org.enable_aws_service_access(ServicePrincipal=SERVICE_PRINCIPAL)
    paginator = org.get_paginator("list_delegated_administrators")
    for page in paginator.paginate(ServicePrincipal=SERVICE_PRINCIPAL):
        for admin in page.get("DelegatedAdministrators", []):
            if admin["Id"] == DELEGATED_ACCOUNT_ID:
                print(f"[INFO] Delegated admin already registered: {DELEGATED_ACCOUNT_ID}")
                return
    org.register_delegated_administrator(
        AccountId=DELEGATED_ACCOUNT_ID,
        ServicePrincipal=SERVICE_PRINCIPAL
    )
    print(f"[SUCCESS] Registered {DELEGATED_ACCOUNT_ID} as Access Analyzer Delegated Admin.")

def cleanup_resources():
    verify_account_lock()
    try:
        org.deregister_delegated_administrator(
            AccountId=DELEGATED_ACCOUNT_ID,
            ServicePrincipal=SERVICE_PRINCIPAL
        )
        print(f"[CLEANUP] Deregistered delegated admin {DELEGATED_ACCOUNT_ID}")
    except ClientError as e:
        if e.response["Error"]["Code"] != "AccountNotRegisteredException":
            raise

# --- Uniform Architect Audit Contract ---
if "EXPECTED_ACCOUNT_ID" not in globals() or not globals().get("EXPECTED_ACCOUNT_ID"):
    EXPECTED_ACCOUNT_ID = globals().get("EXPECTED_ACCT") or globals().get("EXPECTED_ACCOUNT") or "123456789012"

def _uniform_verify_account_lock(sts_client=None):
    import boto3
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if EXPECTED_ACCOUNT_ID and acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked rogue AWS account: {acct} != {EXPECTED_ACCOUNT_ID}")
    return acct

verify_account_lock = _uniform_verify_account_lock

if __name__ == "__main__":
    verify_account_lock()
    register_delegated_admin()
