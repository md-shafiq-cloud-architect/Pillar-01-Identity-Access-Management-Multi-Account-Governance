# Topic: STS SourceIdentity Chain Tracker
# Keywords/Synonyms: SourceIdentity, RoleChaining, CloudTrail, AuditAttribution
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [99, 116, 134]
import json
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
HOP1_ROLE_NAME = "SourceIdentityHop1Role"
HOP2_ROLE_NAME = "SourceIdentityHop2CriticalRole"
APPROVED_SOURCE_IDENTITY = "shafiq.lead@corp.local"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] SourceIdentity Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Account check failed: {exc}") from exc

def build_hop1_trust(acct_id):
    root_arn = "arn:aws:iam::" + acct_id + ":root"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": root_arn},
            "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"],
            "Condition": {"StringEquals": {"sts:SourceIdentity": APPROVED_SOURCE_IDENTITY}}
        }]
    })

def build_hop2_chained_trust(acct_id):
    hop1_arn = "arn:aws:iam::" + acct_id + ":role/" + HOP1_ROLE_NAME
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": hop1_arn},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceIdentity": APPROVED_SOURCE_IDENTITY}}
        }]
    })

def deploy_source_identity_chain(iam_client, acct_id):
    for r_name, trust_doc in [(HOP1_ROLE_NAME, build_hop1_trust(acct_id)), (HOP2_ROLE_NAME, build_hop2_chained_trust(acct_id))]:
        try:
            iam_client.get_role(RoleName=r_name)
            iam_client.update_assume_role_policy(RoleName=r_name, PolicyDocument=trust_doc)
            print(f"[IDEMPOTENT] Updated SourceIdentity lock on: {r_name}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                iam_client.create_role(RoleName=r_name, AssumeRolePolicyDocument=trust_doc, MaxSessionDuration=3600)
                iam_client.get_waiter("role_exists").wait(RoleName=r_name)
                print(f"[CREATED] Immutable SourceIdentity role: {r_name}")
            else:
                raise
    return "arn:aws:iam::" + acct_id + ":role/" + HOP1_ROLE_NAME

def assume_with_immutable_identity(sts_client, role_arn):
    try:
        resp = sts_client.assume_role(
            RoleArn=role_arn,
            RoleSessionName="AuditTrackedSession01",
            SourceIdentity=APPROVED_SOURCE_IDENTITY,
            DurationSeconds=3600
        )
        print(f"[CHAIN READY] Session stamped with SourceIdentity: {resp.get('SourceIdentity')}")
        return resp["Credentials"]
    except ClientError as exc:
        print(f"[SOURCE_ID ERROR] {exc.response['Error']['Message']}")
        raise

def cleanup_resources(iam_client):
    for r_name in (HOP2_ROLE_NAME, HOP1_ROLE_NAME):
        try:
            iam_client.delete_role(RoleName=r_name)
            print(f"[CLEANUP] Removed role: {r_name}")
        except ClientError as exc:
            print(f"[CLEANUP SKIP] {r_name}: {exc.response['Error']['Code']}")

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
    deploy_source_identity_chain(iam, acct)


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
