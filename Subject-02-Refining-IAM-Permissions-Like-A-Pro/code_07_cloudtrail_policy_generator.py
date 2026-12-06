# Topic: CloudTrail Policy Generator
# Keywords/Synonyms: StartPolicyGeneration, GetGeneratedPolicy, CloudTrail Least Privilege
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-02-Refining-IAM-Permissions-Like-A-Pro
# Linked Notes: Subject-02 -> Notes [13]

import os
import json
import boto3
from datetime import datetime, timedelta, timezone
from botocore.config import Config
from botocore.exceptions import ClientError

BOTO_CFG = Config(retries={"max_attempts": 5, "mode": "adaptive"}, connect_timeout=5, read_timeout=15)
REGION = os.environ.get("AWS_REGION", "us-east-1")
EXPECTED_ACCOUNT = os.environ.get("EXPECTED_AWS_ACCOUNT_ID", "")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudTrailPolicyGeneration",
            "Effect": "Allow",
            "Action": [
                "access-analyzer:StartPolicyGeneration",
                "access-analyzer:GetGeneratedPolicy",
                "access-analyzer:CancelPolicyGeneration",
                "cloudtrail:LookupEvents",
                "iam:PassRole",
                "sts:GetCallerIdentity"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity()["Account"]
    if EXPECTED_ACCOUNT and account_id != EXPECTED_ACCOUNT:
        raise RuntimeError(f"Account lock failed: {account_id}")
    return account_id

def trigger_policy_generation(aa_client, principal_arn, trail_arn, service_role_arn, lookback_days=7):
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=lookback_days)
    response = aa_client.start_policy_generation(
        policyGenerationDetails={"principalArn": principal_arn},
        cloudTrailDetails={
            "trails": [{"cloudTrailArn": trail_arn, "regions": [REGION], "allRegions": False}],
            "accessRole": service_role_arn,
            "startTime": start_time,
            "endTime": end_time
        }
    )
    return {"jobId": response["jobId"], "status": "IN_PROGRESS"}

def fetch_generated_policy(aa_client, job_id):
    resp = aa_client.get_generated_policy(jobId=job_id, includeResourcePlaceholders=True)
    status = resp["jobDetails"]["status"]
    policies = resp.get("generatedPolicyResult", {}).get("generatedPolicies", [])
    return {"jobId": job_id, "status": status, "generatedCount": len(policies), "policies": policies}

def cleanup_resources(aa_client, job_id):
    try:
        aa_client.cancel_policy_generation(jobId=job_id)
        return {"cancelled": True, "jobId": job_id}
    except ClientError as exc:
        return {"cancelled": False, "reason": exc.response["Error"]["Code"]}

def run_policy_synthesis(job_id=None, cancel=False):
    sts = boto3.client("sts", region_name=REGION, config=BOTO_CFG)
    aa = boto3.client("accessanalyzer", region_name=REGION, config=BOTO_CFG)
    account_id = verify_account_lock(sts)
    if cancel and job_id:
        return {"account": account_id, "cleanup": cleanup_resources(aa, job_id)}
    if job_id:
        return {"account": account_id, "result": fetch_generated_policy(aa, job_id)}
    principal = "arn:aws:iam::" + account_id + ":role/DevOpsWorkerRole"
    trail = "arn:aws:cloudtrail:" + REGION + ":" + account_id + ":trail/OrgAuditTrail"
    svc_role = "arn:aws:iam::" + account_id + ":role/AccessAnalyzerPolicyGenRole"
    return {"account": account_id, "job": trigger_policy_generation(aa, principal, trail, svc_role)}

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
    print(json.dumps(run_policy_synthesis(), indent=2, default=str))
