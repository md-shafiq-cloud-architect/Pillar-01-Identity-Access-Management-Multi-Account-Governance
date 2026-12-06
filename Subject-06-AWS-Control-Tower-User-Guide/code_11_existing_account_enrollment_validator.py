# Topic: Existing Account Enrollment Validator
# Keywords: AWSControlTowerExecution, Brownfield Enrollment, Legacy Config
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [2, 14, 15, 22, 30]
import os, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:AssumeRole", "organizations:DescribeAccount"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("Enrollment validator must run in Management Account.")

def assume_target_execution_role(target_account_id):
    sts = boto3.client("sts")
    role_arn = f"arn:aws:iam::{target_account_id}:role/AWSControlTowerExecution"
    try:
        creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="CTEnrollmentPrecheck")["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"]
        )
    except ClientError as exc:
        raise RuntimeError(f"Missing or untrusted AWSControlTowerExecution role in {target_account_id}: {exc.response['Error']['Code']}")

def audit_existing_account_readiness(target_account_id, regions):
    session = assume_target_execution_role(target_account_id)
    blockers = []
    for reg in regions:
        cfg = session.client("config", region_name=reg)
        recorders = cfg.describe_configuration_recorders().get("ConfigurationRecorders", [])
        channels = cfg.describe_delivery_channels().get("DeliveryChannels", [])
        if recorders or channels:
            blockers.append({"Region": reg, "Recorders": len(recorders), "DeliveryChannels": len(channels)})
    return {
        "TargetAccount": target_account_id,
        "ExecutionRoleVerified": True,
        "LegacyConfigBlockers": blockers,
        "ReadyForStandardEnroll": len(blockers) == 0
    }

def cleanup_resources():
    CREATED_RESOURCES.clear()

if __name__ == "__main__":
    try:
        verify_account_lock()
        print(json.dumps({"RequiredRole": "AWSControlTowerExecution", "Prereq": "Zero legacy Config recorders/channels unless allow-listed"}, indent=2))
    finally:
        cleanup_resources()
