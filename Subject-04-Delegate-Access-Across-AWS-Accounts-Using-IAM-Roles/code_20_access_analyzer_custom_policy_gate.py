# Topic: Access Analyzer Zelkova Policy Gate
# Keywords/Synonyms: CheckNoNewAccess, CheckAccessNotGranted, ValidatePolicy, Zelkova
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [171, 250, 251, 252]
import json
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] Policy Gate Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Account check failed: {exc}") from exc

def run_ci_cd_policy_gate(aa_client, candidate_policy_json, baseline_policy_json):
    try:
        syntax_resp = aa_client.validate_policy(policyDocument=candidate_policy_json, policyType="IDENTITY_POLICY")
        errors = [f for f in syntax_resp.get("findings", []) if f["findingType"] in ("ERROR", "SECURITY_WARNING")]
        if errors:
            print(f"[GATE BLOCKED] Syntax/Security warnings found: {len(errors)}")
            return False
        no_new = aa_client.check_no_new_access(
            newPolicyDocument=candidate_policy_json,
            existingPolicyDocument=baseline_policy_json,
            policyType="IDENTITY_POLICY"
        )
        if no_new["result"] != "PASS":
            print(f"[GATE BLOCKED] Privilege expansion detected: {no_new.get('message')}")
            return False
        not_granted = aa_client.check_access_not_granted(
            policyDocument=candidate_policy_json,
            access=[{"actions": ["iam:PassRole", "sts:AssumeRoot", "organizations:LeaveOrganization"]}],
            policyType="IDENTITY_POLICY"
        )
        if not_granted["result"] != "PASS":
            print(f"[GATE BLOCKED] Prohibited critical action detected: {not_granted.get('message')}")
            return False
        print("[GATE PASSED] Candidate policy satisfies all custom security standards.")
        return True
    except ClientError as exc:
        print(f"[GATE ERROR] {exc.response['Error']['Message']}")
        raise

def evaluate_sample_policies(aa_client):
    baseline = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::amzn-s3-demo-app/*"}]})
    candidate = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::amzn-s3-demo-app/*"}]})
    return run_ci_cd_policy_gate(aa_client, candidate, baseline)

def cleanup_resources():
    print("[CLEANUP] Stateless Zelkova custom policy gate requires zero teardown.")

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
    aa = boto3.client("accessanalyzer", region_name=REGION)
    verify_account_lock(sts)
    evaluate_sample_policies(aa)
    cleanup_resources()
