# Topic: Audit Cross-Account PrivateLink Guard
# Keywords: PrincipalOrgID, AuditReadOnlyRole, VPC Interface Endpoint
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [1, 11, 13]
import os, json, boto3
from botocore.exceptions import ClientError

AUDIT_ACCOUNT_ID = os.environ.get("AUDIT_ACCOUNT_ID", "333344445555")
ORG_ID = os.environ.get("AWS_ORG_ID", "o-example12345")
HOME_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["iam:GetRole", "ec2:DescribeVpcEndpoints", "sts:AssumeRole"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != AUDIT_ACCOUNT_ID:
        raise PermissionError("Audit cross-account guard must run inside the Audit / Config Aggregator Account.")

def build_org_locked_audit_trust():
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{AUDIT_ACCOUNT_ID}:role/aws-controltower-AuditReadOnlyRole"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:PrincipalOrgID": ORG_ID}}
        }]
    }

def check_controltower_privatelink_endpoint():
    ec2 = boto3.client("ec2", region_name=HOME_REGION)
    service_name = f"com.amazonaws.{HOME_REGION}.controltower"
    paginator = ec2.get_paginator("describe_vpc_endpoints")
    endpoints = []
    for page in paginator.paginate(Filters=[{"Name": "service-name", "Values": [service_name]}]):
        for ep in page.get("VpcEndpoints", []):
            endpoints.append({"VpcEndpointId": ep["VpcEndpointId"], "State": ep["State"], "PrivateDns": ep.get("PrivateDnsEnabled")})
    return {"RequiredService": service_name, "ActiveEndpoints": endpoints}

def cleanup_resources():
    CREATED_RESOURCES.clear()

if __name__ == "__main__":
    try:
        verify_account_lock()
        print(json.dumps({"HardenedReadOnlyTrust": build_org_locked_audit_trust(), "PrivateLink": check_controltower_privatelink_endpoint()}, indent=2))
    finally:
        cleanup_resources()
