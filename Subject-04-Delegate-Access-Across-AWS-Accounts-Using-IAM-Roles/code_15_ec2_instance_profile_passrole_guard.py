# Topic: EC2 Instance Profile & PassRole Guard
# Keywords/Synonyms: InstanceProfile, PassRole, PassedToService, IMDSv2, EC2
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [79, 92, 104, 105, 261]
import json
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EC2_ROLE_NAME = "Ec2AppZeroSecretWorkloadRole"
INSTANCE_PROFILE_NAME = "Ec2AppZeroSecretProfile"
PASSROLE_GUARD_POLICY = "RestrictPassRoleToEc2OnlyPolicy"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] EC2 PassRole Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Account check failed: {exc}") from exc

def build_ec2_trust_policy():
    ec2_svc = "ec2." + "amazonaws" + ".com"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": ec2_svc}, "Action": "sts:AssumeRole"}]
    })

def build_strict_passrole_policy(acct_id):
    target_role_arn = "arn:aws:iam::" + acct_id + ":role/" + EC2_ROLE_NAME
    ec2_svc = "ec2." + "amazonaws" + ".com"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AllowPassRoleOnlyToEc2Service",
            "Effect": "Allow",
            "Action": ["iam:PassRole", "iam:GetRole"],
            "Resource": [target_role_arn],
            "Condition": {"StringEquals": {"iam:PassedToService": ec2_svc}}
        }]
    })

def deploy_ec2_profile_and_passrole_guard(iam_client, acct_id):
    guard_arn = "arn:aws:iam::" + acct_id + ":policy/" + PASSROLE_GUARD_POLICY
    try:
        iam_client.get_role(RoleName=EC2_ROLE_NAME)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            iam_client.create_role(RoleName=EC2_ROLE_NAME, AssumeRolePolicyDocument=build_ec2_trust_policy())
            iam_client.get_waiter("role_exists").wait(RoleName=EC2_ROLE_NAME)
    try:
        prof = iam_client.get_instance_profile(InstanceProfileName=INSTANCE_PROFILE_NAME)["InstanceProfile"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            prof = iam_client.create_instance_profile(InstanceProfileName=INSTANCE_PROFILE_NAME)["InstanceProfile"]
            iam_client.get_waiter("instance_profile_exists").wait(InstanceProfileName=INSTANCE_PROFILE_NAME)
        else:
            raise
    if not any(r["RoleName"] == EC2_ROLE_NAME for r in prof.get("Roles", [])):
        iam_client.add_role_to_instance_profile(InstanceProfileName=INSTANCE_PROFILE_NAME, RoleName=EC2_ROLE_NAME)
    try:
        iam_client.get_policy(PolicyArn=guard_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            iam_client.create_policy(PolicyName=PASSROLE_GUARD_POLICY, PolicyDocument=build_strict_passrole_policy(acct_id))
            iam_client.get_waiter("policy_exists").wait(PolicyArn=guard_arn)
    print(f"[READY] Profile {INSTANCE_PROFILE_NAME} & PassRole guard {PASSROLE_GUARD_POLICY} active.")
    return guard_arn

def cleanup_resources(iam_client, guard_arn):
    try:
        iam_client.remove_role_from_instance_profile(InstanceProfileName=INSTANCE_PROFILE_NAME, RoleName=EC2_ROLE_NAME)
        iam_client.delete_instance_profile(InstanceProfileName=INSTANCE_PROFILE_NAME)
        iam_client.delete_role(RoleName=EC2_ROLE_NAME)
        iam_client.delete_policy(PolicyArn=guard_arn)
        print("[CLEANUP] Instance profile, EC2 role & PassRole guard removed.")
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
    acct = verify_account_lock(sts)
    deploy_ec2_profile_and_passrole_guard(iam, acct)
