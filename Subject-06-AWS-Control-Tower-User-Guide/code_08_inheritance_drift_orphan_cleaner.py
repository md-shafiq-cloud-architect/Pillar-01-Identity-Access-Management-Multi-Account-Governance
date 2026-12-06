# Topic: Inheritance Drift Orphan Cleaner
# Keywords: includeChildren, DisableControl, Drifted Detective Controls
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [2, 14, 15, 20, 32]
import os, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["controltower:ListEnabledControls", "controltower:DisableControl"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("Inheritance drift cleaner must run in Management Account.")

def scan_drifted_child_controls(target_ou_arn):
    ct = boto3.client("controltower")
    paginator = ct.get_paginator("list_enabled_controls")
    drifted = []
    for page in paginator.paginate(targetIdentifier=target_ou_arn, includeChildren=True):
        for ctrl in page.get("enabledControls", []):
            drift = ctrl.get("driftStatusSummary", {}).get("driftStatus")
            if drift == "DRIFTED":
                drifted.append({
                    "EnabledControlArn": ctrl["arn"],
                    "ControlId": ctrl["controlIdentifier"],
                    "Target": ctrl["targetIdentifier"],
                    "DriftStatus": drift
                })
    return drifted

def remediate_orphan_controls(drifted_controls, execute_disable=False):
    ct = boto3.client("controltower")
    actions = []
    for item in drifted_controls:
        ctrl_id = item["ControlId"]
        target = item["Target"]
        if not execute_disable:
            actions.append({"ControlId": ctrl_id, "Target": target, "Action": "DRY_RUN_DISABLE"})
            continue
        try:
            resp = ct.disable_control(controlIdentifier=ctrl_id, targetIdentifier=target)
            actions.append({"ControlId": ctrl_id, "Target": target, "OperationId": resp["operationIdentifier"]})
        except ClientError as exc:
            actions.append({"ControlId": ctrl_id, "Target": target, "Error": exc.response["Error"]["Code"]})
    return actions

def cleanup_resources():
    CREATED_RESOURCES.clear()

if __name__ == "__main__":
    try:
        verify_account_lock()
        ou_arn = f"arn:aws:organizations::{MGMT_ACCOUNT_ID}:ou/o-example123/ou-exam-11112222"
        print(json.dumps({"TargetOU": ou_arn, "Mode": "READY_FOR_ORPHAN_SCAN"}, indent=2))
    finally:
        cleanup_resources()
