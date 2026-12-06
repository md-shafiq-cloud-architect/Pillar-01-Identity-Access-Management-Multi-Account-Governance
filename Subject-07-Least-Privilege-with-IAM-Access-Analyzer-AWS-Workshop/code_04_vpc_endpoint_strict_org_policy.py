# Topic: Vpc Endpoint Strict Org Policy
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [1, 5]

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("VpcEndpointOrgGuard")

EXPECTED_ACCOUNT_ID = "123456789012"
ORG_ID = "o-abc123def4"
VPC_ENDPOINT_ID = "vpce-0123456789abcdef0"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    current = sts_client.get_caller_identity()["Account"]
    if current != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Expected account {EXPECTED_ACCOUNT_ID}, found {current}")
    logger.info("Account verified: %s", current)

def build_vpce_policy():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowOnlyOrgPrincipalsAndResources",
                "Effect": "Allow",
                "Principal": "*",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "aws:PrincipalOrgID": ORG_ID,
                        "aws:ResourceOrgID": ORG_ID
                    }
                }
            }
        ]
    }
    return json.dumps(policy)

def update_vpc_endpoint_policy(ec2_client):
    desc = ec2_client.describe_vpc_endpoints(VpcEndpointIds=[VPC_ENDPOINT_ID])
    if not desc.get("VpcEndpoints"):
        raise ValueError(f"VPC Endpoint {VPC_ENDPOINT_ID} not found")
    policy_str = build_vpce_policy()
    ec2_client.modify_vpc_endpoint(
        VpcEndpointId=VPC_ENDPOINT_ID,
        PolicyDocument=policy_str
    )
    logger.info("Applied strict static OrgID policy to %s", VPC_ENDPOINT_ID)
    return VPC_ENDPOINT_ID

def cleanup_resources(ec2_client):
    default_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]
    })
    try:
        ec2_client.modify_vpc_endpoint(VpcEndpointId=VPC_ENDPOINT_ID, PolicyDocument=default_policy)
        logger.info("Reset VPC endpoint policy to default on %s", VPC_ENDPOINT_ID)
    except ClientError as exc:
        logger.error("Failed resetting VPC endpoint %s: %s", VPC_ENDPOINT_ID, exc)

def main():
    sts = boto3.client("sts")
    ec2 = boto3.client("ec2", region_name=REGION)
    try:
        verify_account_lock(sts)
        update_vpc_endpoint_policy(ec2)
    except (ClientError, PermissionError, ValueError) as err:
        logger.error("VPC endpoint policy update failed: %s", err)
        raise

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
    main()
