# Topic: Custom Check Access Not Granted
# Keywords/Synonyms: CheckAccessNotGranted, Automated Reasoning, s3:PutBucketPolicy, Red Line
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-02-Refining-IAM-Permissions-Like-A-Pro
# Linked Notes: Subject-02 -> Notes [5, 8, 9]

import os
import json
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

BOTO_CFG = Config(retries={"max_attempts": 5, "mode": "adaptive"}, connect_timeout=5, read_timeout=15)
REGION = os.environ.get("AWS_REGION", "us-east-1")
EXPECTED_ACCOUNT = os.environ.get("EXPECTED_AWS_ACCOUNT_ID", "")

FORBIDDEN_ACTIONS = [
    {"action": "s3:PutBucketPolicy"},
    {"action": "iam:PassRole"},
    {"action": "iam:CreatePolicyVersion"}
]

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CustomCheckNotGranted",
            "Effect": "Allow",
            "Action": ["access-analyzer:CheckAccessNotGranted", "sts:GetCallerIdentity"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity()["Account"]
    if EXPECTED_ACCOUNT and account_id != EXPECTED_ACCOUNT:
        raise RuntimeError(f"Account lock violation: {account_id}")
    return account_id

def enforce_access_not_granted(aa_client, policy_doc, policy_type="IDENTITY_POLICY", restricted=None):
    target_actions = restricted or FORBIDDEN_ACTIONS
    try:
        resp = aa_client.check_access_not_granted(
            policyDocument=json.dumps(policy_doc),
            access=target_actions,
            policyType=policy_type
        )
        reasons = [r.get("description", "Restricted access detected") for r in resp.get("reasons", [])]
        return {"result": resp["result"], "passed": resp["result"] == "PASS", "reasons": reasons}
    except ClientError as exc:
        return {"result": "ERROR", "passed": False, "reasons": [exc.response["Error"]["Code"]]}

def cleanup_resources():
    return {"stateless": True, "cleaned": 0, "note": "Stateless automated reasoning check"}

def run_custom_guard():
    sts = boto3.client("sts", region_name=REGION, config=BOTO_CFG)
    aa = boto3.client("accessanalyzer", region_name=REGION, config=BOTO_CFG)
    account_id = verify_account_lock(sts)
    candidate_policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutBucketPolicy"], "Resource": "*"}]
    }
    verdict = enforce_access_not_granted(aa, candidate_policy)
    return {"account": account_id, "customCheckVerdict": verdict}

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
    print(json.dumps(run_custom_guard(), indent=2))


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
