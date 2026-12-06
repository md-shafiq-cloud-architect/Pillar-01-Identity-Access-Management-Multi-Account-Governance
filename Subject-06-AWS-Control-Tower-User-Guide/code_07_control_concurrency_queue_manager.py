# Topic: Control Concurrency Queue Manager
# Keywords: EnableControl Batch, 100 Queue Limit, 10 Concurrent Controls
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [5, 6, 24, 32]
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
