# Topic: Data Perimeter Expected Networks Scp
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [1]

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ExpectedNetworksSCP")

COMPANY_NAME = "EnterpriseCloudCorp"
EXPECTED_ACCOUNT_ID = "123456789012"
CORPORATE_CIDR = "203.0.113.0/24"
APPROVED_VPCE = "vpce-0123456789abcdef0"
POLICY_NAME = f"{COMPANY_NAME}-Expected-Networks-SCP"

def verify_account_lock(sts_client):
    account = sts_client.get_caller_identity()["Account"]
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account context: {account}")
    logger.info("Account verified: %s", account)

def build_network_perimeter_scp():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "EnforceExpectedNetworksOnly",
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {
                    "NotIpAddressIfExists": {"aws:SourceIp": [CORPORATE_CIDR]},
                    "StringNotEqualsIfExists": {"aws:SourceVpce": [APPROVED_VPCE]},
                    "Bool": {"aws:ViaAWSService": "false"}
                }
            }
        ]
    }
    return json.dumps(policy)

def apply_network_scp(org_client):
    doc = build_network_perimeter_scp()
    paginator = org_client.get_paginator("list_policies")
    for page in paginator.paginate(Filter="SERVICE_CONTROL_POLICY"):
        for policy in page.get("Policies", []):
            if policy["Name"] == POLICY_NAME:
                org_client.update_policy(PolicyId=policy["Id"], Content=doc)
                logger.info("Updated network SCP: %s", policy["Id"])
                return policy["Id"]
    resp = org_client.create_policy(
        Content=doc,
        Description="Restrict API calls to corporate CIDR or approved VPC endpoints",
        Name=POLICY_NAME,
        Type="SERVICE_CONTROL_POLICY"
    )
    pol_id = resp["Policy"]["PolicySummary"]["Id"]
    logger.info("Created network SCP: %s", pol_id)
    return pol_id

def cleanup_resources(org_client, policy_id):
    try:
        org_client.delete_policy(PolicyId=policy_id)
        logger.info("Removed network SCP: %s", policy_id)
    except ClientError as exc:
        logger.error("Failed to remove SCP %s: %s", policy_id, exc)

def main():
    sts = boto3.client("sts")
    org = boto3.client("organizations")
    try:
        verify_account_lock(sts)
        apply_network_scp(org)
    except (ClientError, PermissionError) as err:
        logger.error("Network perimeter setup error: %s", err)
        raise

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
    main()
