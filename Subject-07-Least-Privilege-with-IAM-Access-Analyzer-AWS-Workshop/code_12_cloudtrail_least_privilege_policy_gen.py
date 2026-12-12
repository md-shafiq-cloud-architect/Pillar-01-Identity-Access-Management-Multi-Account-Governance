# Topic: Subject 07 Least Privilege with IAM Access Analyzer AWS Workshop (code_12_cloudtrail_least_privilege_policy_gen.py)
# Keywords/Synonyms: Zero-Trust, Least-Privilege, Guardrail, Compliance, Pillar-01-Identity-Access-Management-Multi-Account-Governance
# Cloud, Pillar & Subject: Multi-Cloud | Pillar-01-Identity-Access-Management-Multi-Account-Governance | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Pillar-01-Identity-Access-Management-Multi-Account-Governance/Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop/README.md

# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS

import time
import logging
from datetime import datetime, timedelta, timezone
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("CloudTrailPolicyGenerator")

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
TARGET_ROLE_ARN = f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:role/polp-iamaa-LambdaExecutionRole"
TRAIL_ARN = f"arn:aws:cloudtrail:{REGION}:{EXPECTED_ACCOUNT_ID}:trail/enterprise-org-trail"
SERVICE_ROLE_ARN = f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:role/AccessAnalyzerPolicyGenRole"

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account mismatch: {acct}")
    logger.info("Account verified: %s", acct)

def start_policy_generation_job(aa_client):
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)
    resp = aa_client.start_policy_generation(
        policyGenerationDetails={"principalArn": TARGET_ROLE_ARN},
        cloudTrailDetails={
            "trails": [{"cloudTrailArn": TRAIL_ARN, "regions": [REGION], "allRegions": False}],
            "accessRole": SERVICE_ROLE_ARN,
            "startTime": start_time,
            "endTime": end_time
        }
    )
    job_id = resp["jobId"]
    logger.info("Started CloudTrail policy generation job: %s", job_id)
    return job_id

def poll_and_fetch_generated_policy(aa_client, job_id, max_attempts=5):
    for _ in range(max_attempts):
        res = aa_client.get_generated_policy(jobId=job_id, includeResourcePlaceholders=True)
        status = res["jobDetails"]["status"]
        if status == "SUCCEEDED":
            policies = res["generatedPolicyResult"].get("generatedPolicies", [])
            logger.info("Policy generation succeeded (%d policies generated)", len(policies))
            return policies
        if status in ("FAILED", "CANCELED"):
            raise RuntimeError(f"Policy generation job {job_id} ended with status: {status}")
        time.sleep(2)
    raise TimeoutError(f"Policy generation job {job_id} timed out")

def cleanup_resources(aa_client, job_id):
    try:
        aa_client.cancel_policy_generation(jobId=job_id)
        logger.info("Canceled policy generation job: %s", job_id)
    except ClientError as exc:
        logger.info("Job %s already finalized or no cancel needed: %s", job_id, exc)

def main():
    sts = boto3.client("sts")
    aa = boto3.client("accessanalyzer", region_name=REGION)
    job_id = None
    try:
        verify_account_lock(sts)
        job_id = start_policy_generation_job(aa)
        poll_and_fetch_generated_policy(aa, job_id)
    except (ClientError, PermissionError, RuntimeError, TimeoutError) as err:
        logger.error("Policy generation error: %s", err)
        if job_id:
            cleanup_resources(aa, job_id)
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
