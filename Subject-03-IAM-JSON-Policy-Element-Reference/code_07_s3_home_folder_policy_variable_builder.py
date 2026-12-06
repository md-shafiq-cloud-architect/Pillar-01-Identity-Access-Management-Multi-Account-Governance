# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [2, 4, 11, 19]
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
POLICY_NAME = os.environ.get("GUARD_POLICY_NAME", "Subject03DynamicHomeFolderPolicy")
BUCKET_NAME = os.environ.get("SHARED_HOME_BUCKET", "corp-devops-home-vault")

def build_home_folder_policy(bucket_name):
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowListAllBucketsAndLocation",
                "Effect": "Allow",
                "Action": ["s3:ListAllMyBuckets", "s3:GetBucketLocation"],
                "Resource": "*"
            },
            {
                "Sid": "AllowListPersonalAndTeamFolders",
                "Effect": "Allow",
                "Action": "s3:ListBucket",
                "Resource": f"arn:aws:s3:::{bucket_name}",
                "Condition": {
                    "StringLike": {
                        "s3:prefix": ["", "home/", "home/${aws:username}/*", "teams/${aws:PrincipalTag/team, 'company-wide'}/*"]
                    }
                }
            },
            {
                "Sid": "AllowFullAccessInOwnHomeAndTeamPrefix",
                "Effect": "Allow",
                "Action": "s3:*",
                "Resource": [
                    f"arn:aws:s3:::{bucket_name}/home/${{aws:username}}/*",
                    f"arn:aws:s3:::{bucket_name}/teams/${{aws:PrincipalTag/team, 'company-wide'}}/*"
                ]
            }
        ]
    }

def verify_account_lock(sts_client):
    expected_acct = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
    actual_acct = sts_client.get_caller_identity()["Account"]
    if actual_acct != expected_acct:
        raise RuntimeError(f"Account lock mismatch: {actual_acct} != {expected_acct}")
    return actual_acct

def validate_variable_syntax(policy_doc):
    if policy_doc.get("Version") != "2012-10-17":
        raise ValueError("Policy variables require Version 2012-10-17 or they evaluate as literal strings")
    raw_text = json.dumps(policy_doc)
    if "${aws:username}" not in raw_text or "'company-wide'" not in raw_text:
        raise ValueError("Missing required dynamic username or fallback team variable")

def deploy_home_folder_guard():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    created_arns = []
    try:
        account_id = verify_account_lock(sts)
        policy_doc = build_home_folder_policy(BUCKET_NAME)
        validate_variable_syntax(policy_doc)
        policy_arn = f"arn:aws:iam::{account_id}:policy/{POLICY_NAME}"
        try:
            iam.get_policy(PolicyArn=policy_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                resp = iam.create_policy(
                    PolicyName=POLICY_NAME,
                    PolicyDocument=json.dumps(policy_doc)
                )
                created_arns.append(resp["Policy"]["Arn"])
        return created_arns
    except ClientError as err:
        print(f"[AWS_ERROR] {err.response['Error']['Code']}: {err.response['Error']['Message']}")
        raise

def cleanup_resources(iam_client, created_arns):
    for arn in reversed(created_arns):
        try:
            iam_client.delete_policy(PolicyArn=arn)
            print(f"[CLEANUP] Deleted {arn}")
        except ClientError as err:
            print(f"[CLEANUP_WARN] {arn}: {err.response['Error']['Code']}")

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
    iam_handle = boto3.client("iam", region_name=REGION)
    artifacts = deploy_home_folder_guard()
    cleanup_resources(iam_handle, artifacts)