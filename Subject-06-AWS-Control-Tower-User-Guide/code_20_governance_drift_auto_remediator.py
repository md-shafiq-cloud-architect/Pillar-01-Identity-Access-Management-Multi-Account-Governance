# Topic: Governance Drift Auto-Remediator
# Keywords: ResetEnabledBaseline, ResetEnabledControl, DRIFTED Remediation
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [3, 6, 8, 19, 20, 33]
import os, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["controltower:ListEnabledBaselines", "controltower:ResetEnabledBaseline", "controltower:ListEnabledControls", "controltower:ResetEnabledControl"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("Drift auto-remediator must run in the Management Account.")

def scan_all_governance_drift():
    ct = boto3.client("controltower")
    drifted_baselines = []
    for page in ct.get_paginator("list_enabled_baselines").paginate():
        for b in page.get("enabledBaselines", []):
            if b.get("driftStatusSummary", {}).get("driftStatus") == "DRIFTED":
                drifted_baselines.append({"Arn": b["arn"], "Target": b["targetIdentifier"]})
    drifted_controls = []
    for page in ct.get_paginator("list_enabled_controls").paginate():
        for c in page.get("enabledControls", []):
            if c.get("driftStatusSummary", {}).get("driftStatus") == "DRIFTED":
                drifted_controls.append({"Arn": c["arn"], "ControlId": c["controlIdentifier"], "Target": c["targetIdentifier"]})
    return {"DriftedBaselines": drifted_baselines, "DriftedControls": drifted_controls}

def execute_drift_remediation(drift_report, dry_run=True):
    ct = boto3.client("controltower")
    results = []
    for b in drift_report["DriftedBaselines"]:
        if dry_run:
            results.append({"Type": "Baseline", "Arn": b["Arn"], "Action": "DRY_RUN_RESET"})
        else:
            op = ct.reset_enabled_baseline(enabledBaselineIdentifier=b["Arn"])["operationIdentifier"]
            results.append({"Type": "Baseline", "Arn": b["Arn"], "OperationId": op})
    for c in drift_report["DriftedControls"]:
        if dry_run:
            results.append({"Type": "Control", "Arn": c["Arn"], "Action": "DRY_RUN_RESET"})
        else:
            op = ct.reset_enabled_control(enabledControlIdentifier=c["Arn"])["operationIdentifier"]
            results.append({"Type": "Control", "Arn": c["Arn"], "OperationId": op})
    return results

def cleanup_resources():
    CREATED_RESOURCES.clear()

if __name__ == "__main__":
    try:
        verify_account_lock()
        report = scan_all_governance_drift()
        print(json.dumps({"DriftSummary": report, "RemediationPlan": execute_drift_remediation(report, dry_run=True)}, indent=2))
    finally:
        cleanup_resources()
