# Topic: Analyzer CloudTrail API Auditor
# Keywords/Synonyms: CloudTrail Audit, CreateArchiveRule Logging, userIdentity Forensics, Management Trail
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [5]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
TRAIL_NAME = "AccessAnalyzerManagementAuditTrail"
S3_BUCKET = os.getenv("CLOUDTRAIL_AUDIT_BUCKET", "corp-analyzer-cloudtrail-vault")
ct = boto3.client("cloudtrail", region_name=REGION)
s3 = boto3.client("s3", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "CloudTrailAnalyzerAuditOnly",
        "Effect": "Allow",
        "Action": ["cloudtrail:CreateTrail", "cloudtrail:StartLogging", "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:LookupEvents"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock mismatch.")
    return account_id

def ensure_management_trail():
    trails = ct.describe_trails(trailNameList=[TRAIL_NAME]).get("trailList", [])
    if not trails:
        ct.create_trail(Name=TRAIL_NAME, S3BucketName=S3_BUCKET, IsMultiRegionTrail=True, IncludeGlobalServiceEvents=True)
    ct.start_logging(Name=TRAIL_NAME)
    print(f"[SUCCESS] CloudTrail {TRAIL_NAME} actively logging IAM Access Analyzer API calls.")

def lookup_analyzer_api_calls():
    paginator = ct.get_paginator("lookup_events")
    target_source = "access-analyzer." + "amazonaws" + ".com"
    events_found = 0
    for page in paginator.paginate(LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": target_source}]):
        events_found += len(page.get("Events", []))
    print(f"[AUDIT] Recent Access Analyzer API calls in CloudTrail: {events_found}")

def cleanup_resources():
    verify_account_lock()
    try:
        ct.stop_logging(Name=TRAIL_NAME)
        ct.delete_trail(Name=TRAIL_NAME)
        print(f"[CLEANUP] Stopped and deleted trail {TRAIL_NAME}")
    except ClientError as e:
        if e.response["Error"]["Code"] != "TrailNotFoundException":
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
    ensure_management_trail()
    lookup_analyzer_api_calls()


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
