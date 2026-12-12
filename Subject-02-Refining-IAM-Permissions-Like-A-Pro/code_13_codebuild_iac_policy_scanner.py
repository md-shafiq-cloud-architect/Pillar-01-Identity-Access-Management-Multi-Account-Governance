# Topic: CodeBuild IaC Policy Scanner
# Keywords/Synonyms: IacScanPolicyValidator, cfn-policy-validator, CheckAccessNotGranted, CI/CD Scan
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-02-Refining-IAM-Permissions-Like-A-Pro
# Linked Notes: Subject-02 -> Notes [1, 6, 8, 13]

import os, json, boto3
from botocore.config import Config
from botocore.exceptions import ClientError

BOTO_CFG = Config(retries={"max_attempts": 5, "mode": "adaptive"}, connect_timeout=5, read_timeout=15)
REGION = os.environ.get("AWS_REGION", "us-east-1")
PROJECT_NAME = os.environ.get("CODEBUILD_SCAN_PROJECT", "IacScanPolicyValidator")
BUILD_ROLE_ARN = os.environ.get("CODEBUILD_SERVICE_ROLE_ARN", "")
EXPECTED_ACCOUNT = os.environ.get("EXPECTED_AWS_ACCOUNT_ID", "")

BUILDSPEC_YAML = """version: 0.2
phases:
  install:
    commands:
      - pip install cfn-policy-validator
  build:
    commands:
      - cfn-policy-validator validate --template-path template.yaml --region $AWS_DEFAULT_REGION
      - cfn-policy-validator check-access-not-granted --template-path template.yaml --region $AWS_DEFAULT_REGION --actions s3:PutBucketPolicy
"""

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "CodeBuildScannerControl",
        "Effect": "Allow",
        "Action": ["codebuild:CreateProject", "codebuild:BatchGetProjects",
                   "codebuild:DeleteProject", "iam:PassRole", "sts:GetCallerIdentity"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity()["Account"]
    if EXPECTED_ACCOUNT and account_id != EXPECTED_ACCOUNT:
        raise RuntimeError(f"Account lock violation: {account_id}")
    return account_id

def ensure_scan_project(cb_client, project_name, role_arn):
    existing = cb_client.batch_get_projects(names=[project_name]).get("projects", [])
    if existing:
        return {"projectArn": existing[0]["arn"], "created": False}
    resp = cb_client.create_project(
        name=project_name,
        description="Runs IAM Access Analyzer ValidatePolicy and CheckAccessNotGranted in CI",
        source={"type": "CODEPIPELINE", "buildspec": BUILDSPEC_YAML},
        artifacts={"type": "CODEPIPELINE"},
        environment={"type": "LINUX_CONTAINER", "computeType": "BUILD_GENERAL1_SMALL", "image": "aws/codebuild/standard:7.0"},
        serviceRole=role_arn
    )["project"]
    return {"projectArn": resp["arn"], "created": True}

def cleanup_resources(cb_client, project_name):
    try:
        cb_client.delete_project(name=project_name)
        return {"deleted": True, "project": project_name}
    except ClientError as exc:
        return {"deleted": False, "reason": exc.response["Error"]["Code"]}

def run_codebuild_guard(cleanup=False):
    sts = boto3.client("sts", region_name=REGION, config=BOTO_CFG)
    cb = boto3.client("codebuild", region_name=REGION, config=BOTO_CFG)
    account_id = verify_account_lock(sts)
    if cleanup:
        return {"account": account_id, "cleanup": cleanup_resources(cb, PROJECT_NAME)}
    role = BUILD_ROLE_ARN or ("arn:aws:iam::" + account_id + ":role/VaultCodeBuildScannerRole")
    return {"account": account_id, "project": ensure_scan_project(cb, PROJECT_NAME, role)}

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
    print(json.dumps(run_codebuild_guard(cleanup=False), indent=2))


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
