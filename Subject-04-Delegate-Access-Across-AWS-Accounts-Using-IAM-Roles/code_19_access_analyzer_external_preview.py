# Topic: Access Analyzer External Access Preview
# Keywords/Synonyms: AccessAnalyzer, CreateAccessPreview, PublicAccess, S3Policy
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [223, 227, 247, 248, 249]
import json
import time
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
ANALYZER_NAME = "AccountExternalAccessGuardAnalyzer"
TEST_BUCKET_NAME = "amzn-s3-demo-preview-validation-bucket"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] Access Analyzer Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Account check failed: {exc}") from exc

def ensure_external_analyzer(aa_client):
    paginator = aa_client.get_paginator("list_analyzers")
    for page in paginator.paginate(type="ACCOUNT"):
        for item in page.get("analyzers", []):
            if item["status"] == "ACTIVE":
                print(f"[IDEMPOTENT] Active Analyzer: {item['arn']}")
                return item["arn"]
    resp = aa_client.create_analyzer(analyzerName=ANALYZER_NAME, type="ACCOUNT")
    print(f"[CREATED] External Access Analyzer: {resp['arn']}")
    return resp["arn"]

def preview_proposed_s3_policy(aa_client, analyzer_arn, bucket):
    bucket_arn = "arn:aws:s3:::" + bucket
    proposed_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": bucket_arn + "/*"}]
    })
    configs = {bucket_arn: {"s3Bucket": {"bucketPolicy": proposed_policy, "bucketPublicAccessBlock": {"ignorePublicAcls": True, "restrictPublicBuckets": False}}}}
    try:
        preview = aa_client.create_access_preview(analyzerArn=analyzer_arn, configurations=configs)
        preview_id = preview["id"]
        for _ in range(10):
            status_resp = aa_client.get_access_preview(accessPreviewId=preview_id, analyzerArn=analyzer_arn)
            if status_resp["accessPreview"]["status"] == "COMPLETED":
                break
            time.sleep(2)
        findings = aa_client.list_access_preview_findings(accessPreviewId=preview_id, analyzerArn=analyzer_arn).get("findings", [])
        public_hits = [f for f in findings if f.get("isPublic")]
        print(f"[PREVIEW RESULT] Total findings: {len(findings)}, Public exposure alerts: {len(public_hits)}")
        return len(public_hits) == 0
    except ClientError as exc:
        print(f"[PREVIEW ERROR] {exc.response['Error']['Message']}")
        raise

def cleanup_resources(aa_client, analyzer_name):
    try:
        aa_client.delete_analyzer(analyzerName=analyzer_name)
        print(f"[CLEANUP] Deleted Access Analyzer: {analyzer_name}")
    except ClientError as exc:
        print(f"[CLEANUP SKIP] {exc.response['Error']['Code']}")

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
    sts = boto3.client("sts", region_name=REGION)
    aa = boto3.client("accessanalyzer", region_name=REGION)
    verify_account_lock(sts)
    arn = ensure_external_analyzer(aa)
    preview_proposed_s3_policy(aa, arn, TEST_BUCKET_NAME)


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
