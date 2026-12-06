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

if __name__ == "__main__":
    print(json.dumps(run_custom_guard(), indent=2))
