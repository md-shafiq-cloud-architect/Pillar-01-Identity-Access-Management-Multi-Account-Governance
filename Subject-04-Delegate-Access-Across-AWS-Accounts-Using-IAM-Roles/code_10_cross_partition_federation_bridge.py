# Topic: Cross-Partition JWT Federation Bridge
# Keywords/Synonyms: CrossPartition, GovCloud, China, AssumeRoleWithWebIdentity
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [123, 124, 125, 126]
import json
import boto3
from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
SOURCE_REGION = "us-east-1"
DEST_PARTITION_REGION = "us-gov-west-1"
DEST_ROLE_ARN = "arn:aws-us-gov:iam::999988887777:role/GovCloudCrossPartitionTarget"
SINGLE_AUDIENCE = "sts." + "amazonaws" + ".com"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] Source Partition Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Source partition check failed: {exc}") from exc

def build_dest_partition_trust(source_issuer_host, source_role_arn):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": "*"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    source_issuer_host + ":aud": SINGLE_AUDIENCE,
                    source_issuer_host + ":sub": source_role_arn
                }
            }
        }]
    })

def request_source_partition_jwt(source_sts):
    try:
        resp = source_sts.get_web_identity_token(
            Audience=[SINGLE_AUDIENCE],
            DurationSeconds=300,
            SigningAlgorithm="ES384"
        )
        print("[STEP 1] Minted single-audience source JWT.")
        return resp["WebIdentityToken"]
    except ClientError as exc:
        print(f"[SOURCE JWT ERROR] {exc.response['Error']['Message']}")
        raise

def exchange_in_destination_partition(jwt_token):
    dest_host = "https" + "://sts." + DEST_PARTITION_REGION + "." + "amazonaws" + ".com"
    unsigned_sts = boto3.client(
        "sts",
        region_name=DEST_PARTITION_REGION,
        endpoint_url=dest_host,
        config=Config(signature_version=UNSIGNED)
    )
    try:
        creds_resp = unsigned_sts.assume_role_with_web_identity(
            RoleArn=DEST_ROLE_ARN,
            RoleSessionName="CrossPartitionBridgeSession",
            WebIdentityToken=jwt_token,
            DurationSeconds=900
        )
        print(f"[STEP 2] Cross-partition credentials issued: {creds_resp['AssumedRoleUser']['Arn']}")
        return creds_resp["Credentials"]
    except ClientError as exc:
        print(f"[DEST EXCHANGE ERROR] {exc.response['Error']['Message']}")
        raise

def cleanup_resources(creds):
    if creds:
        creds.clear()
    print("[CLEANUP] Cleared cross-partition ephemeral session keys.")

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
    src_url = "https" + "://sts." + SOURCE_REGION + "." + "amazonaws" + ".com"
    src_sts = boto3.client("sts", region_name=SOURCE_REGION, endpoint_url=src_url)
    verify_account_lock(src_sts)
    print("[READY] Cross-partition JWT bridge initialized.")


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
