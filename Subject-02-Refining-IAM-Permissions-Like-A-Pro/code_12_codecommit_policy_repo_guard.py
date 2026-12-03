# Topic: CodeCommit Policy Repo Guard
# Keywords/Synonyms: CodeCommit Source Vault, vault-iam-policy-iac-repo, Main Branch Init
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-02-Refining-IAM-Permissions-Like-A-Pro

import os
import json
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

BOTO_CFG = Config(retries={"max_attempts": 5, "mode": "adaptive"}, connect_timeout=5, read_timeout=15)
REGION = os.environ.get("AWS_REGION", "us-east-1")
REPO_NAME = os.environ.get("IAM_POLICY_REPO_NAME", "vault-iam-policy-iac-repo")
EXPECTED_ACCOUNT = os.environ.get("EXPECTED_AWS_ACCOUNT_ID", "")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CodeCommitRepoGuard",
            "Effect": "Allow",
            "Action": [
                "codecommit:CreateRepository", "codecommit:GetRepository",
                "codecommit:ListRepositories", "codecommit:PutFile",
                "codecommit:DeleteRepository", "sts:GetCallerIdentity"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity()["Account"]
    if EXPECTED_ACCOUNT and account_id != EXPECTED_ACCOUNT:
        raise RuntimeError(f"Account lock mismatch: {account_id}")
    return account_id

def ensure_policy_repository(cc_client, repo_name):
    paginator = cc_client.get_paginator("list_repositories")
    for page in paginator.paginate():
        for repo in page.get("repositories", []):
            if repo["repositoryName"] == repo_name:
                meta = cc_client.get_repository(repositoryName=repo_name)["repositoryMetadata"]
                return {"repoArn": meta["Arn"], "created": False}
    created = cc_client.create_repository(
        repositoryName=repo_name,
        repositoryDescription="Guarded IAM Policy & IaC repository for Access Analyzer CI/CD",
        tags={"Owner": "md-shafiq-cloud-architect", "Subject": "Subject-02"}
    )["repositoryMetadata"]
    cc_client.put_file(
        repositoryName=repo_name, branchName="main",
        fileContent=b"# Guarded IAM Policies\nAll commits undergo Access Analyzer validation.\n",
        filePath="README.md", commitMessage="Initialize guarded policy repository"
    )
    return {"repoArn": created["Arn"], "created": True}

def cleanup_resources(cc_client, repo_name):
    try:
        res = cc_client.delete_repository(repositoryName=repo_name)
        return {"deleted": True, "repositoryId": res.get("repositoryId", "removed")}
    except ClientError as exc:
        return {"deleted": False, "reason": exc.response["Error"]["Code"]}

def run_repo_guard(cleanup=False):
    sts = boto3.client("sts", region_name=REGION, config=BOTO_CFG)
    cc = boto3.client("codecommit", region_name=REGION, config=BOTO_CFG)
    account_id = verify_account_lock(sts)
    if cleanup:
        return {"account": account_id, "cleanup": cleanup_resources(cc, REPO_NAME)}
    return {"account": account_id, "repository": ensure_policy_repository(cc, REPO_NAME)}

if __name__ == "__main__":
    print(json.dumps(run_repo_guard(cleanup=False), indent=2))
