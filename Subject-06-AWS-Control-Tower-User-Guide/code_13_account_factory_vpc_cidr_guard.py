# Topic: Account Factory VPC CIDR Guard
# Keywords: 172.31.0.0/16 Overlap, RFC1918 CIDR, VPC Peering, Transit Gateway
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [11, 15, 29]
import os, json, ipaddress, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
DEFAULT_CT_CIDR = "172.31.0.0/16"
ALLOWED_SUPERNETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10")
]
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["ec2:DescribeVpcs", "ec2:DescribeSubnets"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("VPC CIDR guard must run in Management Account.")

def validate_account_factory_cidr(proposed_cidr, existing_cidrs):
    net = ipaddress.ip_network(proposed_cidr, strict=True)
    if str(net) == DEFAULT_CT_CIDR:
        raise ValueError("Rejecting default 172.31.0.0/16 CIDR to prevent VPC peering overlap.")
    if net.prefixlen < 16 or net.prefixlen > 28:
        raise ValueError(f"Control Tower VPC CIDR prefix must be between /16 and /28, got /{net.prefixlen}")
    if not any(net.subnet_of(supernet) for supernet in ALLOWED_SUPERNETS):
        raise ValueError(f"CIDR {proposed_cidr} is outside Control Tower allowed RFC1918/CGNAT ranges.")
    for existing in existing_cidrs:
        if net.overlaps(ipaddress.ip_network(existing)):
            raise ValueError(f"CIDR {proposed_cidr} overlaps with existing VPC {existing}.")
    return {"ProposedCIDR": str(net), "PeeringReady": True, "Subnets_Standard_3AZ": 9, "Subnets_USWest1_2AZ": 6}

def cleanup_resources():
    CREATED_RESOURCES.clear()

if __name__ == "__main__":
    try:
        verify_account_lock()
        res = validate_account_factory_cidr("10.20.0.0/16", ["10.10.0.0/16", "10.30.0.0/16"])
        print(json.dumps(res, indent=2))
    finally:
        cleanup_resources()
