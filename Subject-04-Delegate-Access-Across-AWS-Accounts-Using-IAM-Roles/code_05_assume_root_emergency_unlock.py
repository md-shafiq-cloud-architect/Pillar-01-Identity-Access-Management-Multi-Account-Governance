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

if __name__ == "__main__":
    sts_regional = boto3.client("sts", region_name=REGION)
    verify_account_lock(sts_regional)
    ephemeral_creds = assume_privileged_root_session(sts_regional, MEMBER_ACCOUNT_ID)
    unlock_locked_s3_bucket(ephemeral_creds, LOCKED_BUCKET_NAME)
    cleanup_resources(ephemeral_creds)
