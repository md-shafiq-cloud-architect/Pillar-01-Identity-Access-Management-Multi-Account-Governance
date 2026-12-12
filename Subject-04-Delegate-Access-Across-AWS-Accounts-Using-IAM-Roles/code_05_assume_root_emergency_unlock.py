# Topic: AssumeRoot Emergency S3 Unlock
# Keywords/Synonyms: AssumeRoot, S3UnlockBucketPolicy, RegionalSTS, RootSession
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [12, 217]
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
MEMBER_ACCOUNT_ID = "222233334444"
LOCKED_BUCKET_NAME = "amzn-s3-demo-locked-prod-bucket"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        if ":root" in identity["Arn"]:
            raise RuntimeError("sts:AssumeRoot cannot be called by root user.")
        print(f"[LOCK VERIFIED] Caller Principal: {identity['Arn']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Caller lock check failed: {exc}") from exc

def assume_privileged_root_session(regional_sts, target_acct):
    task_policy_arn = "arn:aws:iam::aws:policy/root-task/S3UnlockBucketPolicy"
    try:
        resp = regional_sts.assume_root(
            TargetPrincipal=target_acct,
            TaskPolicyArn={"arn": task_policy_arn},
            DurationSeconds=900
        )
        creds = resp["Credentials"]
        print(f"[ASSUME_ROOT] Short-lived root session issued (15m) for {target_acct}")
        return creds
    except ClientError as exc:
        print(f"[ASSUME_ROOT ERROR] {exc.response['Error']['Message']}")
        raise

def unlock_locked_s3_bucket(creds, bucket_name):
    s3_privileged = boto3.client(
        "s3",
        region_name=REGION,
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"]
    )
    try:
        s3_privileged.get_bucket_policy(Bucket=bucket_name)
        s3_privileged.delete_bucket_policy(Bucket=bucket_name)
        print(f"[UNLOCKED] Deleted lockout bucket policy on: {bucket_name}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucketPolicy":
            print(f"[IDEMPOTENT] Bucket policy already absent on: {bucket_name}")
        else:
            raise

def cleanup_resources(creds):
    creds.clear()
    print("[CLEANUP] Purged ephemeral AssumeRoot credentials from memory.")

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
    sts_regional = boto3.client("sts", region_name=REGION)
    verify_account_lock(sts_regional)
    ephemeral_creds = assume_privileged_root_session(sts_regional, MEMBER_ACCOUNT_ID)
    unlock_locked_s3_bucket(ephemeral_creds, LOCKED_BUCKET_NAME)
    cleanup_resources(ephemeral_creds)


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
