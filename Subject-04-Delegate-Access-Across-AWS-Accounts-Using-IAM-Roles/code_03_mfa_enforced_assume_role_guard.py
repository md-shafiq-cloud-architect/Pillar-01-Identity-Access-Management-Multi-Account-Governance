# Topic: MFA Enforced AssumeRole Guard
# Keywords/Synonyms: MFA, MultiFactorAuthPresent, MultiFactorAuthAge, EC2
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [5, 52, 53, 54]
import json
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
ROLE_NAME = "MfaEnforcedPrivilegedRole"
POLICY_NAME = "Ec2StopTerminateWithMfaPolicy"
MAX_MFA_AGE_SEC = "900"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] MFA Guard Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Account check failed: {exc}") from exc

def build_mfa_trust_policy(acct_id):
    principal_arn = "arn:aws:iam::" + acct_id + ":root"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": principal_arn},
            "Action": "sts:AssumeRole",
            "Condition": {
                "Bool": {"aws:MultiFactorAuthPresent": "true"},
                "NumericLessThan": {"aws:MultiFactorAuthAge": MAX_MFA_AGE_SEC}
            }
        }]
    })

def build_destructive_guard_policy(acct_id):
    ec2_arn = "arn:aws:ec2:" + REGION + ":" + acct_id + ":instance/*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["ec2:StopInstances", "ec2:StartInstances", "ec2:DescribeInstances"],
            "Resource": [ec2_arn],
            "Condition": {"StringEquals": {"aws:ResourceTag/Env": "Staging"}}
        }]
    })

def deploy_mfa_role_guard(iam_client, acct_id):
    policy_arn = "arn:aws:iam::" + acct_id + ":policy/" + POLICY_NAME
    try:
        iam_client.get_role(RoleName=ROLE_NAME)
        iam_client.update_assume_role_policy(RoleName=ROLE_NAME, PolicyDocument=build_mfa_trust_policy(acct_id))
        print(f"[IDEMPOTENT] Updated MFA trust on {ROLE_NAME}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            iam_client.create_role(RoleName=ROLE_NAME, AssumeRolePolicyDocument=build_mfa_trust_policy(acct_id), MaxSessionDuration=3600)
            iam_client.get_waiter("role_exists").wait(RoleName=ROLE_NAME)
            print(f"[CREATED] MFA-locked role: {ROLE_NAME}")
        else:
            raise
    try:
        iam_client.get_policy(PolicyArn=policy_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            iam_client.create_policy(PolicyName=POLICY_NAME, PolicyDocument=build_destructive_guard_policy(acct_id))
            iam_client.get_waiter("policy_exists").wait(PolicyArn=policy_arn)
    iam_client.attach_role_policy(RoleName=ROLE_NAME, PolicyArn=policy_arn)
    print(f"[ENFORCED] MFA age <= {MAX_MFA_AGE_SEC}s required for {ROLE_NAME}")
    return policy_arn

def cleanup_resources(iam_client, policy_arn):
    try:
        iam_client.detach_role_policy(RoleName=ROLE_NAME, PolicyArn=policy_arn)
        iam_client.delete_policy(PolicyArn=policy_arn)
        iam_client.delete_role(RoleName=ROLE_NAME)
        print("[CLEANUP] Removed MFA-enforced role & policy.")
    except ClientError as exc:
        print(f"[CLEANUP SKIP] {exc.response['Error']['Code']}")

if __name__ == "__main__":
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    acct = verify_account_lock(sts)
    deploy_mfa_role_guard(iam, acct)
