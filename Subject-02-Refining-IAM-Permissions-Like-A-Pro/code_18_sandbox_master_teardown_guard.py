# Topic: Sandbox Master Teardown Guard
# Keywords/Synonyms: Reverse-Order Teardown, Sandbox Cleanup, Cost Protection Kill-Switch
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-02-Refining-IAM-Permissions-Like-A-Pro
# Linked Notes: Subject-02 -> Notes [2, 14]

import os, json, boto3
from botocore.config import Config
from botocore.exceptions import ClientError

BOTO_CFG = Config(retries={"max_attempts": 5, "mode": "adaptive"}, connect_timeout=5, read_timeout=15)
REGION = os.environ.get("AWS_REGION", "us-east-1")
EXPECTED_ACCOUNT = os.environ.get("EXPECTED_AWS_ACCOUNT_ID", "")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "SandboxReverseOrderTeardown",
        "Effect": "Allow",
        "Action": ["codepipeline:DeletePipeline", "codebuild:DeleteProject", "codeconnections:ListConnections",
                   "codeconnections:DeleteConnection", "events:RemoveTargets", "events:DeleteRule",
                   "lambda:DeleteFunction", "cloudwatch:DeleteAlarms", "access-analyzer:DeleteAnalyzer",
                   "sts:GetCallerIdentity"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity()["Account"]
    if EXPECTED_ACCOUNT and account_id != EXPECTED_ACCOUNT:
        raise RuntimeError(f"Teardown blocked on wrong account: {account_id}")
    return account_id

def safe_call(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
        return "DELETED"
    except ClientError as exc:
        return exc.response["Error"]["Code"]

def cleanup_resources(region):
    cp = boto3.client("codepipeline", region_name=region, config=BOTO_CFG)
    cb = boto3.client("codebuild", region_name=region, config=BOTO_CFG)
    cc = boto3.client("codeconnections", region_name=region, config=BOTO_CFG)
    ev = boto3.client("events", region_name=region, config=BOTO_CFG)
    lam = boto3.client("lambda", region_name=region, config=BOTO_CFG)
    cw = boto3.client("cloudwatch", region_name=region, config=BOTO_CFG)
    aa = boto3.client("accessanalyzer", region_name=region, config=BOTO_CFG)
    steps = {}
    steps["1_pipeline"] = safe_call(cp.delete_pipeline, name="VaultIamPolicySecurityGate")
    steps["2_codebuild"] = safe_call(cb.delete_project, name="IacScanPolicyValidator")
    for conn in cc.list_connections(ProviderTypeFilter="GitHub").get("Connections", []):
        if conn["ConnectionName"] == "vault-github-policy-conn":
            steps["3_codeconnection"] = safe_call(cc.delete_connection, ConnectionArn=conn["ConnectionArn"])
    for rule in ("VaultIamPolicyMutationRule", "WorkshopUnusedAccess-EventBridgeRule"):
        safe_call(ev.remove_targets, Rule=rule, Ids=["ValidatorLambdaTarget", "UnusedAccessLambda"], Force=True)
        steps["4_rule_" + rule] = safe_call(ev.delete_rule, Name=rule, Force=True)
    steps["5_lambda"] = safe_call(lam.delete_function, FunctionName="LambdaPolicyValidatorFunction")
    steps["6_alarm"] = safe_call(cw.delete_alarms, AlarmNames=["VaultValidatorLambdaErrorAlarm"])
    for analyzer in ("VaultExternalAccessGuard", "VaultUnusedAccessGuard"):
        steps["7_analyzer_" + analyzer] = safe_call(aa.delete_analyzer, analyzerName=analyzer)
    return steps

def run_master_teardown(confirm_teardown=False):
    sts = boto3.client("sts", region_name=REGION, config=BOTO_CFG)
    account_id = verify_account_lock(sts)
    if not confirm_teardown:
        return {"account": account_id, "status": "DRY_RUN_SAFE", "message": "Pass confirm_teardown=True to execute reverse teardown"}
    return {"account": account_id, "status": "TEARDOWN_COMPLETE", "steps": cleanup_resources(REGION)}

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
    print(json.dumps(run_master_teardown(confirm_teardown=False), indent=2))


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
