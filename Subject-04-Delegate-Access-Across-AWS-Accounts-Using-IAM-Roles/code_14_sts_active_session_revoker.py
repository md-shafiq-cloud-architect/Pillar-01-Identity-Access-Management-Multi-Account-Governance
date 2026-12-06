# Topic: STS Active Session Kill-Switch
# Keywords/Synonyms: AWSRevokeOlderSessions, TokenIssueTime, KillSwitch, Revoke
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [93, 132, 137]
import json
from datetime import datetime, timezone
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
COMPROMISED_ROLE_NAME = "VendorIntegrationRole"
REVOKE_POLICY_NAME = "AWSRevokeOlderSessionsKillSwitch"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] Kill-Switch Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Account check failed: {exc}") from exc

def build_revoke_older_sessions_policy(cutoff_iso):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RevokeAllSessionsIssuedBeforeCutoff",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": {"DateLessThan": {"aws:TokenIssueTime": cutoff_iso}}
        }]
    })

def revoke_active_role_sessions(iam_client, role_name):
    cutoff_timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        iam_client.get_role(RoleName=role_name)
        iam_client.put_role_policy(
            RoleName=role_name,
            PolicyName=REVOKE_POLICY_NAME,
            PolicyDocument=build_revoke_older_sessions_policy(cutoff_timestamp)
        )
        print(f"[KILL-SWITCH ACTIVE] All tokens before {cutoff_timestamp} revoked on {role_name}")
        return cutoff_timestamp
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            print(f"[NOT FOUND] Role does not exist: {role_name}")
            return None
        raise

def verify_revocation_status(iam_client, role_name):
    try:
        resp = iam_client.get_role_policy(RoleName=role_name, PolicyName=REVOKE_POLICY_NAME)
        doc = resp["PolicyDocument"]
        cutoff = doc["Statement"][0]["Condition"]["DateLessThan"]["aws:TokenIssueTime"]
        print(f"[VERIFIED] Active cutoff enforced: {cutoff}")
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            print("[VERIFIED] No active session revocation policy attached.")
            return False
        raise

def cleanup_resources(iam_client, role_name):
    try:
        iam_client.delete_role_policy(RoleName=role_name, PolicyName=REVOKE_POLICY_NAME)
        print(f"[CLEANUP] Removed inline revocation policy from {role_name}")
    except ClientError as exc:
        print(f"[CLEANUP SKIP] {exc.response['Error']['Code']}")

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
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    verify_account_lock(sts)
    revoke_active_role_sessions(iam, COMPROMISED_ROLE_NAME)
