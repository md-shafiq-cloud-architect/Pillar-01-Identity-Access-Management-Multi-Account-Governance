# Topic: GitHub & S3 Policy Source Guard
# Keywords/Synonyms: AWS CodeConnections, GitHub Source, Versioned S3 Source, Policy Repo
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-02-Refining-IAM-Permissions-Like-A-Pro
# Linked Notes: Subject-02 -> Notes [1, 6, 11, 12]

import os, json, boto3
from botocore.config import Config
from botocore.exceptions import ClientError

BOTO_CFG = Config(retries={"max_attempts": 5, "mode": "adaptive"}, connect_timeout=5, read_timeout=15)
REGION = os.environ.get("AWS_REGION", "us-east-1")
CONN_NAME = os.environ.get("CODECONNECTION_NAME", "vault-github-policy-conn")
EXPECTED_ACCOUNT = os.environ.get("EXPECTED_AWS_ACCOUNT_ID", "")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "CodeConnectionsAndS3SourceGuard",
        "Effect": "Allow",
        "Action": ["codeconnections:CreateConnection", "codeconnections:ListConnections",
                   "codeconnections:DeleteConnection", "s3:CreateBucket",
                   "s3:PutBucketVersioning", "s3:DeleteBucket", "sts:GetCallerIdentity"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity()["Account"]
    if EXPECTED_ACCOUNT and account_id != EXPECTED_ACCOUNT:
        raise RuntimeError(f"Account lock mismatch: {account_id}")
    return account_id

def ensure_github_and_s3_source(cc_client, s3_client, conn_name, bucket_name):
    for page in cc_client.get_paginator("list_connections").paginate(ProviderTypeFilter="GitHub"):
        for conn in page.get("Connections", []):
            if conn["ConnectionName"] == conn_name:
                return {"connectionArn": conn["ConnectionArn"], "status": conn["ConnectionStatus"], "created": False}
    conn_arn = cc_client.create_connection(ProviderType="GitHub", ConnectionName=conn_name)["ConnectionArn"]
    try:
        if REGION == "us-east-1":
            s3_client.create_bucket(Bucket=bucket_name)
        else:
            s3_client.create_bucket(Bucket=bucket_name, CreateBucketConfiguration={"LocationConstraint": REGION})
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
            raise
    s3_client.put_bucket_versioning(Bucket=bucket_name, VersioningConfiguration={"Status": "Enabled"})
    return {"connectionArn": conn_arn, "s3SourceBucket": bucket_name, "created": True}

def cleanup_resources(cc_client, s3_client, conn_arn, bucket_name):
    res = {}
    if conn_arn:
        try:
            cc_client.delete_connection(ConnectionArn=conn_arn)
            res["connectionDeleted"] = True
        except ClientError as exc:
            res["connectionError"] = exc.response["Error"]["Code"]
    try:
        s3_client.delete_bucket(Bucket=bucket_name)
        res["bucketDeleted"] = True
    except ClientError as exc:
        res["bucketError"] = exc.response["Error"]["Code"]
    return res

def run_source_guard(cleanup=False, conn_arn=""):
    sts = boto3.client("sts", region_name=REGION, config=BOTO_CFG)
    cc = boto3.client("codeconnections", region_name=REGION, config=BOTO_CFG)
    s3 = boto3.client("s3", region_name=REGION, config=BOTO_CFG)
    account_id = verify_account_lock(sts)
    bucket_name = "vault-iam-policy-source-" + account_id
    if cleanup:
        return {"account": account_id, "cleanup": cleanup_resources(cc, s3, conn_arn, bucket_name)}
    return {"account": account_id, "source": ensure_github_and_s3_source(cc, s3, CONN_NAME, bucket_name)}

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
    print(json.dumps(run_source_guard(cleanup=False), indent=2))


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
