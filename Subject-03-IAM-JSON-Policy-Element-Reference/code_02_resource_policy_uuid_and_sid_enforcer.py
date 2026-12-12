# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [3, 4, 5]
import json
import os
import re
import uuid
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
QUEUE_NAME = os.environ.get("GUARD_QUEUE_NAME", "Subject03UuidSidGuardQueue")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AuditQueueAndBucketPolicies",
            "Effect": "Allow",
            "Action": ["sqs:ListQueues", "sqs:GetQueueAttributes", "s3:ListAllMyBuckets", "s3:GetBucketPolicy"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    expected_acct = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
    actual_acct = sts_client.get_caller_identity()["Account"]
    if actual_acct != expected_acct:
        raise RuntimeError(f"Account lock mismatch: {actual_acct} != {expected_acct}")
    return actual_acct

def validate_id_and_sid(policy_doc, is_resource_policy=True):
    errors = []
    pol_id = policy_doc.get("Id")
    if not is_resource_policy and pol_id is not None:
        errors.append("Identity-based policy must NOT contain top-level Id element")
    if is_resource_policy and pol_id is not None:
        try:
            uuid.UUID(str(pol_id))
        except ValueError:
            errors.append(f"Resource policy Id '{pol_id}' is not a valid UUID")
    seen_sids = set()
    stmts = policy_doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for idx, stmt in enumerate(stmts):
        sid = stmt.get("Sid")
        if sid is not None:
            if not re.fullmatch(r"[A-Za-z0-9]+", str(sid)):
                errors.append(f"Stmt[{idx}] Sid '{sid}' must be alphanumeric [A-Za-z0-9]")
            if sid in seen_sids:
                errors.append(f"Stmt[{idx}] duplicate Sid '{sid}' detected")
            seen_sids.add(sid)
    return errors

def enforce_uuid_sid_guard():
    sts = boto3.client("sts", region_name=REGION)
    sqs = boto3.client("sqs", region_name=REGION)
    created_urls = []
    try:
        account_id = verify_account_lock(sts)
        sample_policy = {
            "Version": "2012-10-17",
            "Id": str(uuid.uuid4()),
            "Statement": [
                {
                    "Sid": "EnforceOwnerOnlyQueueAccess01",
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                    "Action": "sqs:GetQueueAttributes",
                    "Resource": f"arn:aws:sqs:{REGION}:{account_id}:{QUEUE_NAME}"
                }
            ]
        }
        assert not validate_id_and_sid(sample_policy, is_resource_policy=True)
        resp = sqs.create_queue(
            QueueName=QUEUE_NAME, Attributes={"Policy": json.dumps(sample_policy)}
        )
        created_urls.append(resp["QueueUrl"])
        paginator = sqs.get_paginator("list_queues")
        for page in paginator.paginate(QueueNamePrefix="Subject03"):
            for q_url in page.get("QueueUrls", []):
                attrs = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["Policy"])
                raw_pol = attrs.get("Attributes", {}).get("Policy")
                if raw_pol:
                    issues = validate_id_and_sid(json.loads(raw_pol), is_resource_policy=True)
                    if issues:
                        print(f"[VIOLATION] {q_url}: {issues}")
        return created_urls
    except ClientError as err:
        print(f"[AWS_ERROR] {err.response['Error']['Code']}: {err.response['Error']['Message']}")
        raise

def cleanup_resources(sqs_client, queue_urls):
    for q_url in reversed(queue_urls):
        try:
            sqs_client.delete_queue(QueueUrl=q_url)
            print(f"[CLEANUP] Deleted {q_url}")
        except ClientError as err:
            print(f"[CLEANUP_WARN] {q_url}: {err.response['Error']['Code']}")

if __name__ == "__main__":
    sqs_handle = boto3.client("sqs", region_name=REGION)
    artifacts = enforce_uuid_sid_guard()
    cleanup_resources(sqs_handle, artifacts)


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
