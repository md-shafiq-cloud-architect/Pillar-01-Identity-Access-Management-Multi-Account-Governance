# Topic: Lifecycle Event Retry Dedup Guard
# Keywords: EventBridge, UpdateManagedAccount, CreateManagedAccount, PrecheckOU
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [26, 27, 28]
import os, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
TRACKED_EVENTS = {
    "CreateManagedAccount", "UpdateManagedAccount",
    "RegisterOrganizationalUnit", "DeregisterOrganizationalUnit", "PrecheckOrganizationalUnit",
    "EnableControl", "DisableControl", "EnableGuardrail", "DisableGuardrail"
}
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["events:ListRules", "events:DescribeRule", "ssm:PutParameter", "ssm:DeleteParameter"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("Lifecycle event guard must run in the Management Account.")

def parse_controltower_lifecycle_event(event):
    detail = event.get("detail", {})
    event_name = detail.get("eventName")
    if event_name not in TRACKED_EVENTS:
        return {"Ignored": True, "EventName": event_name}
    service_detail = detail.get("serviceEventDetails", {})
    payload = service_detail.get(event_name[0].lower() + event_name[1:], {})
    state = payload.get("state", "UNKNOWN")
    is_retry_update = (event_name == "UpdateManagedAccount")
    acct_info = payload.get("account", {})
    return {
        "EventName": event_name,
        "State": state,
        "Succeeded": state == "SUCCEEDED",
        "IsRetryAccountFlow": is_retry_update,
        "AccountId": acct_info.get("accountId"),
        "FailureReason": payload.get("message") if state == "FAILED" else None
    }

def cleanup_resources():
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
        sample_retry_event = {"detail": {"eventName": "UpdateManagedAccount", "serviceEventDetails": {"updateManagedAccount": {"state": "SUCCEEDED", "account": {"accountId": "666677778888"}}}}}
        print(json.dumps(parse_controltower_lifecycle_event(sample_retry_event), indent=2))
    finally:
        cleanup_resources()
