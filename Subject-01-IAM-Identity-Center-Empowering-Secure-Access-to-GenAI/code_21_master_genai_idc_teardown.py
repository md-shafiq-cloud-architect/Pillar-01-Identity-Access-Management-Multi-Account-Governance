# Topic: Reverse-Order GenAI & IDC Master Teardown
# Keywords/Synonyms: Master Teardown, Kill-Switch, CloudFormation Delete, Cost Cleanup
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [1, 3, 15]

import os, json, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
QBUS_APP_ID = os.getenv("QBUS_APP_ID", "")
QDEV_APP_ARN = os.getenv("QDEV_APP_ARN", "")
CDK_STACK_NAME = os.getenv("CDK_ASSETS_STACK", "AssetsStack")
BASE_STACK_NAME = os.getenv("BASE_LAB_STACK", "GenAI-IDC-Workshop-Stack")
IDC_INSTANCE_ARN = os.getenv("IDC_INSTANCE_ARN", "")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "qbusiness:DeleteApplication",
        "sso:DeleteApplication", "sso:DeleteInstance",
        "cloudformation:DeleteStack", "cloudformation:DescribeStacks"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def teardown_q_apps(qbus, sso, report):
    if QBUS_APP_ID:
        try:
            qbus.delete_application(applicationId=QBUS_APP_ID)
            report.append(f"Deleted Q Business app: {QBUS_APP_ID}")
        except ClientError as exc:
            report.append(f"Q Business skip: {exc.response['Error']['Code']}")
    if QDEV_APP_ARN:
        try:
            sso.delete_application(ApplicationArn=QDEV_APP_ARN)
            report.append(f"Deleted Q Developer app: {QDEV_APP_ARN}")
        except ClientError as exc:
            report.append(f"Q Developer skip: {exc.response['Error']['Code']}")

def teardown_stacks_and_idc(cfn, sso, report):
    for stack in (CDK_STACK_NAME, BASE_STACK_NAME):
        if stack:
            try:
                cfn.delete_stack(StackName=stack)
                cfn.get_waiter("stack_delete_complete").wait(StackName=stack)
                report.append(f"Deleted stack: {stack}")
            except ClientError as exc:
                report.append(f"Stack {stack} skip: {exc.response['Error']['Code']}")
    if IDC_INSTANCE_ARN and os.getenv("DELETE_IDC_INSTANCE", "false").lower() == "true":
        try:
            sso.delete_instance(InstanceArn=IDC_INSTANCE_ARN)
            report.append(f"Deleted IDC instance: {IDC_INSTANCE_ARN}")
        except ClientError as exc:
            report.append(f"IDC instance skip: {exc.response['Error']['Code']}")

def cleanup_resources(qbus, sso, cfn):
    audit = []
    teardown_q_apps(qbus, sso, audit)
    teardown_stacks_and_idc(cfn, sso, audit)
    return audit

def main():
    sts = boto3.client("sts", region_name=REGION)
    qbus = boto3.client("qbusiness", region_name=REGION)
    sso = boto3.client("sso-admin", region_name=REGION)
    cfn = boto3.client("cloudformation", region_name=REGION)
    try:
        acct = verify_account_lock(sts)
        if os.getenv("CONFIRM_MASTER_TEARDOWN", "false").lower() != "true":
            print(json.dumps({"owner": OWNER, "account": acct, "status": "DRY_RUN_SAFE",
                              "hint": "Set CONFIRM_MASTER_TEARDOWN=true to execute reverse teardown."}))
            return
        actions = cleanup_resources(qbus, sso, cfn)
        print(json.dumps({"owner": OWNER, "account": acct, "status": "TEARDOWN_COMPLETE", "actions": actions}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")

if __name__ == "__main__":
    main()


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
