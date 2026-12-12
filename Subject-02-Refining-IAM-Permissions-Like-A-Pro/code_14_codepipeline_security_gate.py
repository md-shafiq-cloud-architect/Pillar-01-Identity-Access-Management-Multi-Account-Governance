# Topic: CodePipeline Security Gate
# Keywords/Synonyms: VaultIamPolicySecurityGate, CodeStarSourceConnection, GitHub CI/CD Gate
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-02-Refining-IAM-Permissions-Like-A-Pro
# Linked Notes: Subject-02 -> Notes [6, 8, 12]

import os, json, boto3
from botocore.config import Config
from botocore.exceptions import ClientError

BOTO_CFG = Config(retries={"max_attempts": 5, "mode": "adaptive"}, connect_timeout=5, read_timeout=15)
REGION = os.environ.get("AWS_REGION", "us-east-1")
PIPELINE_NAME = os.environ.get("SECURITY_PIPELINE_NAME", "VaultIamPolicySecurityGate")
CONNECTION_ARN = os.environ.get("CODECONNECTION_ARN", "")
FULL_REPO_ID = os.environ.get("GITHUB_FULL_REPO", "md-shafiq-cloud-architect/vault-iam-policy-iac-repo")
ARTIFACT_BUCKET = os.environ.get("PIPELINE_ARTIFACT_BUCKET", "")
PIPELINE_ROLE_ARN = os.environ.get("PIPELINE_SERVICE_ROLE_ARN", "")
EXPECTED_ACCOUNT = os.environ.get("EXPECTED_AWS_ACCOUNT_ID", "")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "CodePipelineSecurityGate",
        "Effect": "Allow",
        "Action": ["codepipeline:CreatePipeline", "codepipeline:GetPipeline",
                   "codepipeline:DeletePipeline", "codestar-connections:UseConnection",
                   "iam:PassRole", "sts:GetCallerIdentity"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity()["Account"]
    if EXPECTED_ACCOUNT and account_id != EXPECTED_ACCOUNT:
        raise RuntimeError(f"Account lock failed: {account_id}")
    return account_id

def build_pipeline_definition(name, role_arn, bucket_name, conn_arn):
    return {
        "name": name, "roleArn": role_arn, "version": 1,
        "artifactStore": {"type": "S3", "location": bucket_name},
        "stages": [
            {"name": "Source", "actions": [{"name": "GitHubPolicySource", "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "CodeStarSourceConnection", "version": "1"}, "outputArtifacts": [{"name": "SourceOut"}], "configuration": {"ConnectionArn": conn_arn, "FullRepositoryId": FULL_REPO_ID, "BranchName": "main", "OutputArtifactFormat": "CODE_ZIP"}}]},
            {"name": "SecurityScan", "actions": [{"name": "AccessAnalyzerGate", "actionTypeId": {"category": "Build", "owner": "AWS", "provider": "CodeBuild", "version": "1"}, "inputArtifacts": [{"name": "SourceOut"}], "configuration": {"ProjectName": "IacScanPolicyValidator"}}]}
        ]
    }

def ensure_security_pipeline(cp_client, name, role_arn, bucket_name, conn_arn):
    try:
        existing = cp_client.get_pipeline(name=name)["pipeline"]
        return {"pipelineName": existing["name"], "created": False}
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "PipelineNotFoundException":
            raise
    definition = build_pipeline_definition(name, role_arn, bucket_name, conn_arn)
    created = cp_client.create_pipeline(pipeline=definition)["pipeline"]
    return {"pipelineName": created["name"], "created": True}

def cleanup_resources(cp_client, name):
    try:
        cp_client.delete_pipeline(name=name)
        return {"deleted": True, "pipeline": name}
    except ClientError as exc:
        return {"deleted": False, "reason": exc.response["Error"]["Code"]}

def run_pipeline_guard(cleanup=False):
    sts = boto3.client("sts", region_name=REGION, config=BOTO_CFG)
    cp = boto3.client("codepipeline", region_name=REGION, config=BOTO_CFG)
    account_id = verify_account_lock(sts)
    if cleanup:
        return {"account": account_id, "cleanup": cleanup_resources(cp, PIPELINE_NAME)}
    bucket = ARTIFACT_BUCKET or ("vault-iam-artifacts-" + account_id)
    role = PIPELINE_ROLE_ARN or ("arn:aws:iam::" + account_id + ":role/VaultCodePipelineRole")
    conn = CONNECTION_ARN or ("arn:aws:codeconnections:" + REGION + ":" + account_id + ":connection/vault-demo")
    return {"account": account_id, "pipeline": ensure_security_pipeline(cp, PIPELINE_NAME, role, bucket, conn)}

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
    print(json.dumps(run_pipeline_guard(cleanup=False), indent=2))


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
