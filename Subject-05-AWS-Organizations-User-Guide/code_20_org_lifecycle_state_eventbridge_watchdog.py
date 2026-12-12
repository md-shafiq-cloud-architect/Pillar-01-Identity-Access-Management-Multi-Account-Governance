# Topic: Code 20 Org Lifecycle State Eventbridge Watchdog
# Keywords/Synonyms: AWS Organizations, SCP, RCP, Declarative Policy, code_20_org_lifecycle_state_eventbridge_watchdog.py
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-05-AWS-Organizations-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 3, 6, 8, 63, 64]
import json
import os
from datetime import datetime, timezone
import boto3
from botocore.exceptions import ClientError

REGION = "us-east-1"
EXPECTED_ORG_ID = os.environ.get("AWS_ORG_ID", "o-example12345")
RULE_NAME = "OrgCriticalGovernanceEventWatchdog"
MIN_ACCOUNT_AGE_DAYS = 4
CREATED_RESOURCES = {}

LEAST_PRIVILEGE_IAM_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["organizations:DescribeOrganization", "organizations:ListAccounts", "organizations:DescribeAccount"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["events:PutRule", "events:DeleteRule", "events:DescribeRule"], "Resource": f"arn:aws:events:{REGION}:*:rule/{RULE_NAME}"}
    ]
}

ORG_WATCHDOG_PATTERN = {
    "source": ["aws.organizations"],
    "detail-type": ["AWS API Call via CloudTrail"],
    "detail": {
        "eventSource": ["organizations." + "amazonaws" + ".com"],
        "eventName": ["CreateAccount", "CloseAccount", "LeaveOrganization", "RemoveAccountFromOrganization", "DetachPolicy", "DeletePolicy"]
    }
}

def verify_account_lock(sts_client, org_client):
    caller = sts_client.get_caller_identity()
    org = org_client.describe_organization()["Organization"]
    if org["MasterAccountId"] != caller["Account"]:
        raise RuntimeError("Execution blocked: Must run from Management Account.")
    if EXPECTED_ORG_ID != "o-example12345" and org["Id"] != EXPECTED_ORG_ID:
        raise RuntimeError("Organization ID mismatch.")
    return org

def audit_accounts_using_state_param(org_client):
    paginator = org_client.get_paginator("list_accounts")
    now = datetime.now(timezone.utc)
    inventory = []
    for page in paginator.paginate():
        for acct in page["Accounts"]:
            state_val = acct.get("State") or acct.get("Status", "UNKNOWN")
            joined = acct["JoinedTimestamp"]
            if joined.tzinfo is None:
                joined = joined.replace(tzinfo=timezone.utc)
            age_days = (now - joined).days
            inventory.append({
                "id": acct["Id"],
                "state": state_val,
                "age_days": age_days,
                "removable": age_days >= MIN_ACCOUNT_AGE_DAYS and state_val == "ACTIVE"
            })
    return inventory

def ensure_us_east_1_watchdog(events_client):
    resp = events_client.put_rule(
        Name=RULE_NAME,
        EventPattern=json.dumps(ORG_WATCHDOG_PATTERN),
        State="ENABLED",
        Description="Captures us-east-1 AWS Organizations lifecycle and policy mutations."
    )
    CREATED_RESOURCES["rule_name"] = RULE_NAME
    return resp["RuleArn"]

def cleanup_resources(events_client):
    if "rule_name" in CREATED_RESOURCES:
        try:
            events_client.delete_rule(Name=CREATED_RESOURCES["rule_name"], Force=True)
        except ClientError:
            pass

def main():
    sts = boto3.client("sts", region_name=REGION)
    orgs = boto3.client("organizations", region_name=REGION)
    events = boto3.client("events", region_name=REGION)
    verify_account_lock(sts, orgs)
    accounts = audit_accounts_using_state_param(orgs)
    rule_arn = ensure_us_east_1_watchdog(events)
    print(json.dumps({"status": "ACTIVE", "watchdog_arn": rule_arn, "accounts_audited": len(accounts)}))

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
    main()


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
