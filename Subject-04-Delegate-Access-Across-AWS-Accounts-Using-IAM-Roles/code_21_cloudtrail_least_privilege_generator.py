# Topic: CloudTrail Least-Privilege Policy Generator
# Keywords/Synonyms: StartPolicyGeneration, GetGeneratedPolicy, CloudTrail, LeastPrivilege
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [29, 90, 167, 253]
from datetime import datetime, timedelta, timezone
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
TARGET_ROLE_NAME = "OverPermissiveDeveloperRole"
CLOUDTRAIL_ARN = "arn:aws:cloudtrail:us-east-1:111111111111:trail/OrgAuditTrail"
ACCESS_ROLE_ARN = "arn:aws:iam::111111111111:role/AccessAnalyzerMonitorServiceRole"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] Policy Generator Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Account check failed: {exc}") from exc

def start_cloudtrail_policy_generation(aa_client, acct_id):
    principal_arn = "arn:aws:iam::" + acct_id + ":role/" + TARGET_ROLE_NAME
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=30)
    try:
        resp = aa_client.start_policy_generation(
            policyGenerationDetails={"principalArn": principal_arn},
            cloudTrailDetails={
                "trails": [{"cloudTrailArn": CLOUDTRAIL_ARN, "regions": [REGION], "allRegions": False}],
                "accessRole": ACCESS_ROLE_ARN,
                "startTime": start_time,
                "endTime": end_time
            }
        )
        job_id = resp["jobId"]
        print(f"[STARTED] CloudTrail least-privilege policy job: {job_id}")
        return job_id
    except ClientError as exc:
        print(f"[GENERATION ERROR] {exc.response['Error']['Message']}")
        raise

def fetch_generated_policy(aa_client, job_id):
    try:
        resp = aa_client.get_generated_policy(jobId=job_id, includeResourcePlaceholders=True, includeServiceLevelTemplate=True)
        status = resp["jobDetails"]["status"]
        print(f"[JOB STATUS] {job_id} -> {status}")
        if status == "SUCCEEDED":
            policies = resp["generatedPolicyResult"].get("generatedPolicies", [])
            print(f"[GENERATED] Produced {len(policies)} least-privilege policy document(s).")
            return [p["policy"] for p in policies]
        return []
    except ClientError as exc:
        print(f"[FETCH ERROR] {exc.response['Error']['Message']}")
        raise

def cleanup_resources(aa_client, job_id):
    try:
        aa_client.cancel_policy_generation(jobId=job_id)
        print(f"[CLEANUP] Cancelled active policy generation job: {job_id}")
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
    aa = boto3.client("accessanalyzer", region_name=REGION)
    acct = verify_account_lock(sts)
    jid = start_cloudtrail_policy_generation(aa, acct)
    fetch_generated_policy(aa, jid)
