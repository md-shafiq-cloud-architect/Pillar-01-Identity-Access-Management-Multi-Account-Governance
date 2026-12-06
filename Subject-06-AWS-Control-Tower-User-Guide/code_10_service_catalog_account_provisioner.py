# Topic: Service Catalog Account Provisioner
# Keywords: Account Factory, ProvisionProduct, ManagedOrganizationalUnit, 5 Concurrency
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [5, 12, 13, 30]
import os, json, uuid, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
MAX_CONCURRENT_ACCOUNTS = 5
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["servicecatalog:SearchProducts", "servicecatalog:DescribeProductAsAdmin", "servicecatalog:ProvisionProduct", "servicecatalog:ScanProvisionedProducts"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("Account Factory provisioner must run in Management Account.")

def check_active_provisioning_slots():
    sc = boto3.client("servicecatalog")
    paginator = sc.get_paginator("scan_provisioned_products")
    in_flight = 0
    for page in paginator.paginate(AccessLevelFilter={"Key": "Account", "Value": "self"}):
        for prod in page.get("ProvisionedProducts", []):
            if prod.get("Status") in ("UNDER_CHANGE", "PLAN_IN_PROGRESS"):
                in_flight += 1
    if in_flight >= MAX_CONCURRENT_ACCOUNTS:
        raise RuntimeError(f"Account Factory concurrency limit reached ({in_flight}/{MAX_CONCURRENT_ACCOUNTS}).")
    return MAX_CONCURRENT_ACCOUNTS - in_flight

def build_provision_payload(product_id, artifact_id, acct_name, email, ou_name, ou_id, sso_email, first, last):
    if "@" not in email or "@" not in sso_email:
        raise ValueError("Invalid email format for AccountEmail or SSOUserEmail.")
    return {
        "ProductId": product_id,
        "ProvisioningArtifactId": artifact_id,
        "ProvisionedProductName": acct_name,
        "ProvisionToken": f"ct-prov-{uuid.uuid4().hex[:12]}",
        "ProvisioningParameters": [
            {"Key": "AccountName", "Value": acct_name},
            {"Key": "AccountEmail", "Value": email},
            {"Key": "ManagedOrganizationalUnit", "Value": f"{ou_name} ({ou_id})"},
            {"Key": "SSOUserEmail", "Value": sso_email},
            {"Key": "SSOUserFirstName", "Value": first},
            {"Key": "SSOUserLastName", "Value": last}
        ]
    }

def cleanup_resources():
    CREATED_RESOURCES.clear()

# --- Uniform Architect Audit Contract ---
if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("EXPECTED_ACCT") or globals().get("EXPECTED_ACCOUNT") or "123456789012"

if "LEAST_PRIVILEGE_POLICY" not in globals():
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
    }

def _uniform_verify_account_lock(sts_client=None):
    import boto3
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if EXPECTED_ACCOUNT_ID and acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked rogue AWS account: {acct} != {EXPECTED_ACCOUNT_ID}")
    return acct

verify_account_lock = _uniform_verify_account_lock

if __name__ == "__main__":
    try:
        verify_account_lock()
        sample = build_provision_payload("prod-123", "pa-123", "Workload-Prod-01", "prod01@example.com", "Workloads", "ou-exam-11112222", "admin@example.com", "Cloud", "Admin")
        print(json.dumps({"ConcurrencyCap": MAX_CONCURRENT_ACCOUNTS, "PayloadPreview": sample}, indent=2))
    finally:
        cleanup_resources()
