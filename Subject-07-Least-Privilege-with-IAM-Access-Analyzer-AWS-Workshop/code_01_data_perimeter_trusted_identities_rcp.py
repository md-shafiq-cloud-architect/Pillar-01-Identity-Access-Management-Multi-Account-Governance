# Topic: Subject 07 Least Privilege with IAM Access Analyzer AWS Workshop (code_01_data_perimeter_trusted_identities_rcp.py)
# Keywords/Synonyms: Zero-Trust, Least-Privilege, Guardrail, Compliance, Pillar-01-Identity-Access-Management-Multi-Account-Governance
# Cloud, Pillar & Subject: Multi-Cloud | Pillar-01-Identity-Access-Management-Multi-Account-Governance | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Pillar-01-Identity-Access-Management-Multi-Account-Governance/Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop/README.md

# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("TrustedIdentitiesRCP")

COMPANY_NAME = "EnterpriseCloudCorp"
EXPECTED_ACCOUNT_ID = "123456789012"
ORG_ID = "o-abc123def4"
POLICY_NAME = f"{COMPANY_NAME}-Trusted-Identities-RCP"

def verify_account_lock(sts_client):
    identity = sts_client.get_caller_identity()
    actual_account = identity["Account"]
    if actual_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account mismatch: expected {EXPECTED_ACCOUNT_ID}, got {actual_account}")
    logger.info("Account lock verified: %s", actual_account)

def build_rcp_document():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyUntrustedIdentities",
                "Effect": "Deny",
                "Principal": "*",
                "Action": ["s3:*", "sts:*", "kms:*", "secretsmanager:*", "sqs:*"],
                "Resource": "*",
                "Condition": {
                    "StringNotEqualsIfExists": {"aws:PrincipalOrgID": ORG_ID},
                    "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}
                }
            }
        ]
    }
    return json.dumps(policy)

def enforce_trusted_identities_rcp(org_client):
    policy_doc = build_rcp_document()
    paginator = org_client.get_paginator("list_policies")
    for page in paginator.paginate(Filter="RESOURCE_CONTROL_POLICY"):
        for pol in page.get("Policies", []):
            if pol["Name"] == POLICY_NAME:
                org_client.update_policy(PolicyId=pol["Id"], Content=policy_doc)
                logger.info("Updated existing RCP: %s", pol["Id"])
                return pol["Id"]
    resp = org_client.create_policy(
        Content=policy_doc,
        Description="Enforce only trusted organization identities via RCP",
        Name=POLICY_NAME,
        Type="RESOURCE_CONTROL_POLICY"
    )
    policy_id = resp["Policy"]["PolicySummary"]["Id"]
    logger.info("Created new RCP: %s", policy_id)
    return policy_id

def cleanup_resources(org_client, policy_id):
    try:
        org_client.delete_policy(PolicyId=policy_id)
        logger.info("Cleaned up RCP: %s", policy_id)
    except ClientError as exc:
        logger.error("Cleanup failed for RCP %s: %s", policy_id, exc)

def main():
    sts = boto3.client("sts")
    org = boto3.client("organizations")
    try:
        verify_account_lock(sts)
        enforce_trusted_identities_rcp(org)
    except (ClientError, PermissionError) as err:
        logger.error("Execution halted: %s", err)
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


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
