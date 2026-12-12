# Topic: Subject 06 AWS Control Tower User Guide (code_07_control_concurrency_queue_manager.py)
# Keywords/Synonyms: Zero-Trust, Least-Privilege, Guardrail, Compliance, Pillar-01-Identity-Access-Management-Multi-Account-Governance
# Cloud, Pillar & Subject: Multi-Cloud | Pillar-01-Identity-Access-Management-Multi-Account-Governance | Subject-06-AWS-Control-Tower-User-Guide
# Linked Notes: Pillar-01-Identity-Access-Management-Multi-Account-Governance/Subject-06-AWS-Control-Tower-User-Guide/README.md

# Keywords: EnableControl Batch, 100 Queue Limit, 10 Concurrent Controls
import os, json, time, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
MAX_ACTIVE_API_BATCH = 10
MAX_TOTAL_QUEUE_LIMIT = 100
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["controltower:EnableControl", "controltower:DisableControl", "controltower:ListControlOperations"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("Control queue manager must run in Management Account.")

def get_in_progress_control_operations():
    ct = boto3.client("controltower")
    paginator = ct.get_paginator("list_control_operations")
    active = []
    for page in paginator.paginate(filter={"statuses": ["IN_PROGRESS"]}):
        active.extend(page.get("controlOperations", []))
    return active

def queue_controls_with_concurrency_guard(target_ou_arn, control_arns, dry_run=True):
    if len(control_arns) > MAX_TOTAL_QUEUE_LIMIT:
        raise ValueError(f"Exceeds Control Tower 100 concurrent control queue limit: {len(control_arns)}")
    ct = boto3.client("controltower")
    submitted = []
    for idx in range(0, len(control_arns), MAX_ACTIVE_API_BATCH):
        batch = control_arns[idx:idx + MAX_ACTIVE_API_BATCH]
        if not dry_run:
            while len(get_in_progress_control_operations()) >= MAX_ACTIVE_API_BATCH:
                time.sleep(5)
        for ctrl_arn in batch:
            if dry_run:
                submitted.append({"Control": ctrl_arn, "Target": target_ou_arn, "Status": "DRY_RUN_QUEUED"})
            else:
                resp = ct.enable_control(controlIdentifier=ctrl_arn, targetIdentifier=target_ou_arn)
                op_id = resp["operationIdentifier"]
                CREATED_RESOURCES.append(("control", ctrl_arn, target_ou_arn))
                submitted.append({"Control": ctrl_arn, "OperationId": op_id})
    return submitted

def cleanup_resources():
    ct = boto3.client("controltower")
    for item in reversed(CREATED_RESOURCES):
        try:
            if item[0] == "control":
                ct.disable_control(controlIdentifier=item[1], targetIdentifier=item[2])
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
        sample_ou = f"arn:aws:organizations::{MGMT_ACCOUNT_ID}:ou/o-example123/ou-exam-11112222"
        sample_ctrls = [f"arn:aws:controltower:us-east-1::control/CT.S3.PR.{i}" for i in range(1, 13)]
        print(json.dumps(queue_controls_with_concurrency_guard(sample_ou, sample_ctrls, dry_run=True), indent=2))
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
