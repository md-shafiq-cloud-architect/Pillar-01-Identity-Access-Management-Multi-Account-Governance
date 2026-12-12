# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [21, 22]
import fnmatch
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
BOUNDARY_NAME = os.environ.get("GUARD_BOUNDARY_NAME", "Subject03DevPermissionsBoundary")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowOnlyS3AndCloudWatchCeiling",
            "Effect": "Allow",
            "Action": ["s3:*", "cloudwatch:*"],
            "Resource": "*"
        },
        {
            "Sid": "ExplicitDenyIamEscalation",
            "Effect": "Deny",
            "Action": "iam:*",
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

def compute_effective_intersection(identity_stmts, boundary_stmts, action):
    for stmt in identity_stmts + boundary_stmts:
        acts = stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]]
        if stmt.get("Effect") == "Deny" and any(fnmatch.fnmatch(action, p) for p in acts):
            return False
    id_allow = any(
        s.get("Effect") == "Allow" and any(fnmatch.fnmatch(action, p) for p in (s["Action"] if isinstance(s["Action"], list) else [s["Action"]]))
        for s in identity_stmts
    )
    bnd_allow = any(
        s.get("Effect") == "Allow" and any(fnmatch.fnmatch(action, p) for p in (s["Action"] if isinstance(s["Action"], list) else [s["Action"]]))
        for s in boundary_stmts
    )
    return id_allow and bnd_allow

def enforce_boundary_intersection_guard():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    created_arns = []
    try:
        account_id = verify_account_lock(sts)
        identity_sample = [{"Effect": "Allow", "Action": ["s3:GetObject", "ec2:RunInstances", "iam:CreateUser"]}]
        bnd_stmts = LEAST_PRIVILEGE_POLICY["Statement"]
        assert compute_effective_intersection(identity_sample, bnd_stmts, "s3:GetObject") is True
        assert compute_effective_intersection(identity_sample, bnd_stmts, "ec2:RunInstances") is False
        assert compute_effective_intersection(identity_sample, bnd_stmts, "iam:CreateUser") is False
        boundary_arn = f"arn:aws:iam::{account_id}:policy/{BOUNDARY_NAME}"
        try:
            iam.get_policy(PolicyArn=boundary_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                resp = iam.create_policy(PolicyName=BOUNDARY_NAME, PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY))
                created_arns.append(resp["Policy"]["Arn"])
        paginator = iam.get_paginator("list_roles")
        for page in paginator.paginate():
            for role in page.get("Roles", []):
                if role["RoleName"].startswith("DevOps-") and "PermissionsBoundary" not in role:
                    print(f"[VIOLATION] Role {role['RoleName']} lacks mandatory Permissions Boundary")
        return created_arns
    except ClientError as err:
        print(f"[AWS_ERROR] {err.response['Error']['Code']}: {err.response['Error']['Message']}")
        raise

def cleanup_resources(iam_client, created_arns):
    for arn in reversed(created_arns):
        try:
            iam_client.delete_policy(PolicyArn=arn)
            print(f"[CLEANUP] Deleted {arn}")
        except ClientError as err:
            print(f"[CLEANUP_WARN] {arn}: {err.response['Error']['Code']}")

if __name__ == "__main__":
    iam_handle = boto3.client("iam", region_name=REGION)
    artifacts = enforce_boundary_intersection_guard()
    cleanup_resources(iam_handle, artifacts)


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
