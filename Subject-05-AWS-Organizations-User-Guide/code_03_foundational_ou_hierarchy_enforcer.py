# Topic: Code 03 Foundational Ou Hierarchy Enforcer
# Keywords/Synonyms: AWS Organizations, SCP, RCP, Declarative Policy, code_03_foundational_ou_hierarchy_enforcer.py
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-05-AWS-Organizations-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 2, 8, 9]
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = "us-east-1"
EXPECTED_ORG_ID = os.environ.get("AWS_ORG_ID", "o-example12345")
CREATED_OUS = []

LEAST_PRIVILEGE_IAM_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["organizations:DescribeOrganization", "organizations:ListRoots", "organizations:ListOrganizationalUnitsForParent", "organizations:CreateOrganizationalUnit", "organizations:DeleteOrganizationalUnit", "organizations:TagResource"], "Resource": "*"}
    ]
}

FOUNDATIONAL_TREE = {
    "Security": ["Prod", "SDLC"],
    "Infrastructure": ["Prod", "SDLC"],
    "Workloads": ["Prod", "SDLC"],
    "Sandbox": [],
    "Policy-Staging": [],
    "Suspended": []
}

def verify_account_lock(sts_client, org_client):
    caller = sts_client.get_caller_identity()
    org = org_client.describe_organization()["Organization"]
    if org["MasterAccountId"] != caller["Account"]:
        raise RuntimeError("Execution blocked: Must run from Management Account.")
    if EXPECTED_ORG_ID != "o-example12345" and org["Id"] != EXPECTED_ORG_ID:
        raise RuntimeError(f"Org ID mismatch: {org['Id']}")
    return org

def get_or_create_ou(org_client, parent_id, name):
    paginator = org_client.get_paginator("list_organizational_units_for_parent")
    for page in paginator.paginate(ParentId=parent_id):
        for ou in page["OrganizationalUnits"]:
            if ou["Name"] == name:
                return ou["Id"]
    resp = org_client.create_organizational_unit(
        ParentId=parent_id,
        Name=name,
        Tags=[{"Key": "ManagedBy", "Value": "OrgArchitectureGuard"}]
    )
    ou_id = resp["OrganizationalUnit"]["Id"]
    CREATED_OUS.append(ou_id)
    return ou_id

def enforce_ou_hierarchy(org_client):
    root_id = org_client.list_roots()["Roots"][0]["Id"]
    topology = {"Root": root_id, "OUs": {}}
    for top_ou, children in FOUNDATIONAL_TREE.items():
        top_id = get_or_create_ou(org_client, root_id, top_ou)
        topology["OUs"][top_ou] = {"id": top_id, "children": {}}
        for child_ou in children:
            child_id = get_or_create_ou(org_client, top_id, child_ou)
            topology["OUs"][top_ou]["children"][child_ou] = child_id
    return topology

def cleanup_resources(org_client):
    for ou_id in reversed(CREATED_OUS):
        try:
            org_client.delete_organizational_unit(OrganizationalUnitId=ou_id)
        except ClientError:
            pass

def main():
    sts = boto3.client("sts", region_name=REGION)
    orgs = boto3.client("organizations", region_name=REGION)
    verify_account_lock(sts, orgs)
    result = enforce_ou_hierarchy(orgs)
    print(json.dumps({"status": "ENFORCED", "hierarchy": result}))

if __name__ == "__main__":
    main()
