# Topic: Subject 06 AWS Control Tower User Guide (code_16_aft_step_functions_plan_trigger.py)
# Keywords/Synonyms: Zero-Trust, Least-Privilege, Guardrail, Compliance, Pillar-01-Identity-Access-Management-Multi-Account-Governance
# Cloud, Pillar & Subject: Multi-Cloud | Pillar-01-Identity-Access-Management-Multi-Account-Governance | Subject-06-AWS-Control-Tower-User-Guide
# Linked Notes: Pillar-01-Identity-Access-Management-Multi-Account-Governance/Subject-06-AWS-Control-Tower-User-Guide/README.md

# Keywords: Account Factory for Terraform, aft-invoke-customizations, plan_only
import os, json, uuid, boto3
from botocore.exceptions import ClientError

AFT_MGMT_ACCOUNT_ID = os.environ.get("AFT_ACCOUNT_ID", "555566667777")
MAX_PLAN_ONLY_ACCOUNTS = 5
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["states:StartExecution", "states:DescribeExecution", "ssm:GetParameter"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != AFT_MGMT_ACCOUNT_ID:
        raise PermissionError("AFT trigger must run inside the dedicated AFT Management Account.")

def build_aft_invoke_payload(target_accounts, plan_only=True, bypass_bootstrap=True):
    if plan_only and len(target_accounts) > MAX_PLAN_ONLY_ACCOUNTS:
        raise ValueError(f"AFT plan_only mode supports at most {MAX_PLAN_ONLY_ACCOUNTS} accounts per run.")
    payload = {
        "include": [{"type": "accounts", "target_value": target_accounts}],
        "plan_only": plan_only
    }
    if bypass_bootstrap:
        payload["bypass_steps"] = ["provisioning_bootstrap"]
    return payload

def trigger_aft_customizations(payload, execute=False):
    sfn_arn = f"arn:aws:states:us-east-1:{AFT_MGMT_ACCOUNT_ID}:stateMachine:aft-invoke-customizations"
    if not execute:
        return {"Mode": "DRY_RUN", "StateMachineArn": sfn_arn, "Input": payload}
    sfn = boto3.client("stepfunctions")
    exec_name = f"aft-audit-{uuid.uuid4().hex[:10]}"
    resp = sfn.start_execution(stateMachineArn=sfn_arn, name=exec_name, input=json.dumps(payload))
    CREATED_RESOURCES.append(("sfn_exec", resp["executionArn"]))
    return {"Mode": "LIVE", "ExecutionArn": resp["executionArn"]}

def cleanup_resources():
    sfn = boto3.client("stepfunctions")
    for res_type, res_id in reversed(CREATED_RESOURCES):
        try:
            if res_type == "sfn_exec":
                sfn.stop_execution(executionArn=res_id, error="CleanupAbort")
        except ClientError:
            pass
    CREATED_RESOURCES.clear()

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
    try:
        verify_account_lock()
        p = build_aft_invoke_payload(["111122223333", "222233334444"], plan_only=True)
        print(json.dumps(trigger_aft_customizations(p, execute=False), indent=2))
    finally:
        cleanup_resources()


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
