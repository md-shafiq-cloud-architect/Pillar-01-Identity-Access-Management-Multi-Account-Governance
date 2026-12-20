# Topic: Stolen Credential Detection via MAC and IP Address Tracking
# Keywords/Synonyms: MAC Address, IP Anomaly, Stolen Credentials, CIDR Block, FATF Exec Summary
# Cloud, Pillar & Subject: AWS | Pillar-01-IAM | Subject-03-FATF-Digital-ID
# Linked Notes: Subject-03 -> Notes [1]

import ipaddress
import os
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageQuarantineIPSet",
            "Effect": "Allow",
            "Action": ["ec2:CreateSecurityGroup", "ec2:DeleteSecurityGroup", "ec2:DescribeSecurityGroups"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def validate_device_network_binding(ip_addr: str, mac_addr: str, allowed_cidr: str, ec2_client=None):
    verify_account_lock()
    if not re.match(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$", mac_addr):
        raise ValueError("Invalid MAC address signature detected")
    ip_obj = ipaddress.ip_address(ip_addr)
    net_obj = ipaddress.ip_network(allowed_cidr, strict=False)
    if net_obj.prefixlen == 0:
        raise ValueError("Open 0.0.0.0/0 CIDR strictly prohibited")
    if ip_obj not in net_obj:
        raise ValueError(f"Credential theft alert: IP {ip_addr} outside trusted {allowed_cidr}")
    client = ec2_client or boto3.client("ec2", region_name=AWS_REGION)
    try:
        resp = client.create_security_group(GroupName="fatf-device-lock-sg", Description="MAC-IP Verified Guard")
        sg_id = resp["GroupId"]
        CREATED_RESOURCES.append(("sg", sg_id))
        return {"status": "BOUND", "security_group": sg_id, "mac": mac_addr}
    except ClientError as exc:
        raise RuntimeError(f"EC2 guard setup failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name=AWS_REGION)
    for res_type, res_id in reversed(CREATED_RESOURCES):
        if res_type == "sg":
            try:
                client.delete_security_group(GroupId=res_id)
            except ClientError:
                pass
    CREATED_RESOURCES.clear()
    return True
