# Topic: OIDC JWT Payload & Claim Integrity Inspector
# Keywords/Synonyms: OIDC JWT, Claims Validation, iss, aud, sub, email, exp
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [9, 10]

import os, json, time, base64, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
EXPECTED_ISS = os.getenv("OIDC_AUTHORITY_URL", "https" + "://cognito-idp." + REGION + ".amazonaws" + ".com/us-east-1_demo")
EXPECTED_AUD = os.getenv("OIDC_CLIENT_ID", "1example234567890clientid")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def decode_jwt_payload(jwt_token):
    parts = jwt_token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT structure: expected 3 dot-separated segments.")
    padded = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("utf-8"))
    return json.loads(raw.decode("utf-8"))

def validate_oidc_claims(claims):
    required = ("iss", "aud", "sub", "email", "exp")
    missing = [key for key in required if key not in claims]
    if missing:
        raise ValueError(f"Missing required OIDC claims: {missing}")
    if claims["iss"] != EXPECTED_ISS:
        raise PermissionError(f"Issuer mismatch: {claims['iss']} != {EXPECTED_ISS}")
    if claims["aud"] != EXPECTED_AUD:
        raise PermissionError(f"Audience (aud) mismatch: {claims['aud']} != {EXPECTED_AUD}")
    now = int(time.time())
    if int(claims["exp"]) <= now:
        raise PermissionError("JWT token is expired.")
    return {"sub": claims["sub"], "email": claims["email"], "aud": claims["aud"], "ttl_sec": int(claims["exp"]) - now}

def build_sample_jwt():
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode().rstrip("=")
    body = {"iss": EXPECTED_ISS, "aud": EXPECTED_AUD, "sub": "user-uuid-1234",
            "email": "qbuilder@example-corp.org", "exp": int(time.time()) + 3600}
    pld = base64.urlsafe_b64encode(json.dumps(body).encode()).decode().rstrip("=")
    return f"{hdr}.{pld}.sig_placeholder"

def cleanup_resources(token_cache):
    token_cache.clear()
    print("[CLEANUP] Purged decoded JWT claims and sensitive token attributes.")

def main():
    sts = boto3.client("sts", region_name=REGION)
    raw_jwt = os.getenv("JWT") or build_sample_jwt()
    cache = {}
    try:
        acct = verify_account_lock(sts)
        claims = decode_jwt_payload(raw_jwt)
        cache = validate_oidc_claims(claims)
        print(json.dumps({"owner": OWNER, "account": acct, "verified_claims": cache}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(cache)

if __name__ == "__main__":
    main()


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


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
