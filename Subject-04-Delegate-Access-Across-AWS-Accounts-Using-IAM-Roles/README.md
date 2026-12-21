![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-04: Delegate Access Across AWS Accounts Using IAM Roles

> **Architect & Owner:** MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)

## Part I: Architect X-Ray (code_01 - code_22)

### code_01_cross_account_s3_role_delegation.py — Linked Notes: `[1, 72, 91, 165]`
Establishes a cross-account IAM role granting temporary, least-privilege S3 access to a trusted source account without sharing long-term keys. Enforces TLS-only transport and blocks object deletion (s3:DeleteObject). Trade-off: assuming the role suspends the caller's original account permissions for the session.
* **Q1:** *Why avoid s3:*?* Prevents a compromised source identity from wiping buckets or altering bucket policies.
* **Q2:** *Can root switch roles in the console?* No, AWS blocks root users from console role switching.

### code_02_external_id_confused_deputy_guard.py — Linked Notes: `[70, 74, 78]`
Prevents the cross-account confused deputy problem when delegating read-only audit access to third-party vendors via a cryptographically random sts:ExternalId. Trade-off: operational coupling requires synchronizing ID rotations with the vendor.
* **Q1:** *Is sts:ExternalId encrypted?* No, anyone with iam:GetRole can view it; security relies on tenant uniqueness.
* **Q2:** *Does AWS Console support ExternalId?* No, callers must use the sts:AssumeRole API or CLI.

### code_03_mfa_enforced_assume_role_guard.py — Linked Notes: `[5, 52, 53, 54]`
Protects sensitive EC2 stop/start actions behind an IAM role requiring fresh MFA (aws:MultiFactorAuthPresent and age < 900s). Trade-off: automated CI/CD pipelines cannot assume this role directly.
* **Q1:** *Does MultiFactorAuthPresent persist after AssumeRole?* No, it is validated only at assumption time.
* **Q2:** *Can FIDO2 passkeys pass MFA into CLI AssumeRole?* No, CLI AssumeRole requires a TOTP token.

### code_04_centralized_member_root_lockdown.py — Linked Notes: `[10, 11, 200]`
Enables centralized root access management in AWS Organizations and registers a security account as delegated administrator, stripping standalone member root credentials. Trade-off: member teams must request temporary root sessions centrally.
* **Q1:** *Can a member account enable this?* No, only the Organizations management account can enable it.
* **Q2:** *What happens upon deregistering the delegated admin?* Member accounts stay locked; the old admin loses central root rights.

### code_05_assume_root_emergency_unlock.py — Linked Notes: `[12, 217]`
Uses sts:AssumeRoot from a regional STS endpoint with S3UnlockBucketPolicy to delete lockout S3 bucket policies via a 15-minute scoped root session. Trade-off: fails on global STS endpoints or if called by a root user.
* **Q1:** *Does global STS support AssumeRoot?* No, a regional STS endpoint is mandatory.
* **Q2:** *How to audit AssumeRoot actions?* Correlate accessKeyId across management and member CloudTrail logs.

### code_06_abac_tag_based_secret_guard.py — Linked Notes: `[3, 142, 144, 163, 164]`
Enforces ABAC on Secrets Manager by matching access-project and access-team tags while denying access-* tag mutations. Trade-off: untagged or mistagged secrets become completely inaccessible.
* **Q1:** *Why deny TagResource on access-*?* Prevents developers from relabeling tags to read other teams' secrets.
* **Q2:** *Are IAM role tag keys case-sensitive?* No, they are case-insensitive and overwrite on mismatch.

### code_07_saml_idp_assertion_encryptor.py — Linked Notes: `[6, 7, 8, 83, 112, 113, 114, 263]`
Registers a SAML 2.0 IdP and creates a federated role locked to a regional AWS SAML endpoint (SAML:aud) with session tags and source identity support. Trade-off: external IdP URLs must match the exact regional endpoint.
* **Q1:** *Why must SAML metadata be UTF-8 without BOM?* IAM rejects BOM-prefixed XML with a parse error.
* **Q2:** *What path is needed for assertion encryption?* Append /acs/IdP-ID to the sign-in endpoint and SAML:aud.

### code_08_github_oidc_sub_claim_guard.py — Linked Notes: `[81, 82, 108, 109, 110, 111]`
Configures a GitHub Actions OIDC provider and locks the role trust policy to an exact sub claim (repo:org/repo:ref:refs/heads/main). Trade-off: feature branches require separate non-production roles.
* **Q1:** *Why require a sub claim on GitHub OIDC?* Prevents cross-tenant impersonation from external GitHub repositories.
* **Q2:** *What clock-skew tolerance does IAM allow on OIDC JWTs?* Up to five minutes past the exp claim.

### code_09_outbound_jwt_federation_guard.py — Linked Notes: `[119, 120, 121, 122]`
Enables outbound identity federation and restricts sts:GetWebIdentityToken to mint 300-second ES384 JWTs for specific audiences without static API keys. Trade-off: works only on regional STS endpoints.
* **Q1:** *Why pair Null check with ForAllValues:StringEquals?* Prevents bypass when the audience list is empty.
* **Q2:** *Which signing algorithms are supported?* ES384 (recommended), ES256, and RS256.

### code_10_cross_partition_federation_bridge.py — Linked Notes: `[123, 124, 125, 126]`
Bridges AWS partition boundaries (aws to aws-us-gov/aws-cn) by minting a single-audience source JWT and exchanging it via unsigned AssumeRoleWithWebIdentity. Trade-off: destination SCPs/RCPs can revoke active sessions instantly.
* **Q1:** *Why send the destination call unsigned?* The destination partition verifies the source OIDC JWT signature directly.
* **Q2:** *Does this work within the same partition?* No, same-partition delegation must use standard AssumeRole.

### code_11_sts_source_identity_tracker.py — Linked Notes: `[99, 116, 134]`
Enforces an immutable sts:SourceIdentity stamp across a two-hop role chain so original caller identity persists in CloudTrail logs. Trade-off: roles requiring SourceIdentity cannot be assumed via console role switching.
* **Q1:** *Can SourceIdentity be altered on the second hop?* No, it is immutable once set and fails with AccessDenied.
* **Q2:** *What naming rules apply?* 2-256 chars ([a-zA-Z_0-9+=,.@-]), never starting with aws:.

### code_12_transitive_session_tag_enforcer.py — Linked Notes: `[4, 69, 152]`
Locks multi-hop role chaining by requiring cost-center and project-id session tags marked as TransitiveTagKeys to propagate ABAC metadata. Trade-off: chained role sessions are capped at 1 hour (DurationSeconds <= 3600).
* **Q1:** *Do transitive tags override static destination role tags?* Yes, incoming transitive session tags take precedence.
* **Q2:** *Does GetFederationToken support TransitiveTagKeys?* No, it supports only non-transitive session tags.

### code_13_session_policy_privilege_narrower.py — Linked Notes: `[103, 128, 130, 133]`
Narrows a broad S3 role to read-only during sts:AssumeRole by passing an inline session policy (permission intersection). Trade-off: session policies count toward the 4,096-byte STS token size limit.
* **Q1:** *Can a session policy expand role permissions?* No, effective access is strictly the intersection of both policies.
* **Q2:** *What happens if GetFederationToken omits a session policy?* The session starts with zero identity permissions.

### code_14_sts_active_session_revoker.py — Linked Notes: `[93, 132, 137]`
Injects AWSRevokeOlderSessions inline deny policy conditioned on aws:TokenIssueTime to immediately invalidate leaked temporary credentials. Trade-off: disconnects all active users sharing that role.
* **Q1:** *Does this revoke service-linked or Identity Center roles?* No, Identity Center sessions must be revoked centrally.
* **Q2:** *Why might CLI calls still fail after re-authenticating?* Users must clear cached tokens in ~/.aws/cli/cache.

### code_15_ec2_instance_profile_passrole_guard.py — Linked Notes: `[79, 92, 104, 105, 261]`
Provisions an EC2 instance profile and restricts iam:PassRole via iam:PassedToService: ://amazonaws.com and exact role ARN. Trade-off: replacing a role in an active profile can take up to 1 hour unless reassociated.
* **Q1:** *How many roles fit in one instance profile?* Strictly one role per profile.
* **Q2:** *Does PassRole appear as its own CloudTrail event?* No, audit it via RunInstances or CreateFunction.

### code_16_data_perimeter_identity_resource_guard.py — Linked Notes: `[70, 159]`
Deploys an Organizations SCP enforcing aws:ResourceOrgID and aws:SourceVpc data perimeters while exempting aws:ViaAWSService and aws:PrincipalIsAWSService. Trade-off: external SaaS resources require explicit ARN exemptions.
* **Q1:** *Why exempt aws:PrincipalIsAWSService?* AWS background services originate outside your VPC.
* **Q2:** *Do SCPs restrict the management account?* No, SCPs apply only to member accounts and OUs.

### code_17_permissions_boundary_delegation_guard.py — Linked Notes: `[160, 162]`
Delegates IAM user creation under /team-dev/* by requiring CompanyDeveloperMaxBoundary and blocking boundary removal. Trade-off: new AWS services must be added to the shared boundary centrally.
* **Q1:** *Does a boundary block direct same-account bucket policies?* No, explicit resource-based grants still apply unless denied.
* **Q2:** *Can service-linked roles have permissions boundaries?* No, AWS prohibits boundaries on service-linked roles.

### code_18_fas_called_via_service_guard.py — Linked Notes: `[166]`
Protects an S3 bucket with a VPC restriction while exempting Forward Access Sessions (aws:CalledVia: ["://amazonaws.com"]). Trade-off: any VPC user permitted to query Athena can read through that chain.
* **Q1:** *Why does aws:SourceVpc fail during Athena queries?* SourceVpc does not propagate across Forward Access Sessions.
* **Q2:** *Difference between CalledViaFirst and CalledViaLast?* First is the entry service; Last is the immediate downstream caller.

### code_19_access_analyzer_external_preview.py — Linked Notes: `[223, 227, 247, 248, 249]`
Simulates proposed S3 bucket policies via CreateAccessPreview to detect public or cross-account leaks (isPublic) before deployment. Trade-off: requires an active regional analyzer and short polling latency.
* **Q1:** *Does CreateAccessPreview alter live bucket policies?* No, it runs purely in a dry-run sandbox.
* **Q2:** *Why create analyzers in every active region?* Analyzers evaluate regional resources only within their own region.

### code_20_access_analyzer_custom_policy_gate.py — Linked Notes: `[171, 250, 251, 252]`
Combines ValidatePolicy with Zelkova CheckNoNewAccess and CheckAccessNotGranted to block privilege expansion in CI/CD. Trade-off: incurs per-API billing and cannot evaluate live keys like aws:PrincipalOrgID.
* **Q1:** *How does CheckNoNewAccess handle ambiguous conditions?* It fails closed (FAIL) when zero new access cannot be proven.
* **Q2:** *Why assign unique Sid values to statements?* Speeds up debugging by pinpointing exact failing statements.

### code_21_cloudtrail_least_privilege_generator.py — Linked Notes: `[29, 90, 167, 253]`
Runs StartPolicyGeneration over 30 days of CloudTrail management events to synthesize least-privilege policies for broad roles. Trade-off: excludes S3 data events and iam:PassRole, requiring manual review.
* **Q1:** *Why are S3 object reads missing from generated policies?* Policy generation analyzes CloudTrail management events only.
* **Q2:** *How long do generated policies persist?* Up to seven days before expiring.

### code_22_unused_credentials_rotator_reaper.py — Linked Notes: `[35, 39, 40, 58, 59, 98, 179, 212]`
Audits IAM users and roles idle for 90+ days, deactivating stale keys (Status="Inactive") while exempting EmergencyBreakGlassAdmin. Trade-off: annual batch jobs need explicit exemptions.
* **Q1:** *Why deactivate keys before deleting them?* Deactivation is reversible if a legacy workload breaks.
* **Q2:** *Why skip /aws-service-role/ roles?* Service-linked roles are managed by parent AWS services.


---

## Part II: Production Control, Mutation & Kill-Switch Manual (code_01 - code_22)

### code_01_cross_account_s3_role_delegation.py
Configure TRUSTED_ACCOUNT_ID, BUCKET_NAME, ROLE_NAME, and REGION at the top of the script before deploying the cross-account S3 role. For safe teardown, run cleanup_resources(iam, policy_arn) to detach the managed policy, delete the policy, and remove the IAM role in reverse order.

### code_02_external_id_confused_deputy_guard.py
Set VENDOR_ACCOUNT_ID and ROLE_NAME to generate a cryptographically random sts:ExternalId and bind it to the vendor trust policy. To rotate credentials or decommission the vendor, re-run deploy_external_id_guard(iam, acct) or call cleanup_resources(iam, policy_arn).

### code_03_mfa_enforced_assume_role_guard.py
Adjust MAX_MFA_AGE_SEC (default "900") and REGION to control how recently a user must authenticate with MFA before assuming MfaEnforcedPrivilegedRole. Execute cleanup_resources(iam, policy_arn) to detach the EC2 policy and delete the MFA-gated role.

### code_04_centralized_member_root_lockdown.py
Run this script from the AWS Organizations management account after setting SECURITY_DELEGATED_ADMIN_ID to your central security account ID. Call cleanup_resources(org, iam, admin_acct) to deregister the delegated administrator and disable centralized root sessions and credentials management.

### code_05_assume_root_emergency_unlock.py
Specify MEMBER_ACCOUNT_ID, LOCKED_BUCKET_NAME, and the target REGION to request a 15-minute sts:AssumeRoot session using S3UnlockBucketPolicy. Calling cleanup_resources(ephemeral_creds) immediately purges the temporary root session keys from memory.

### code_06_abac_tag_based_secret_guard.py
Set PROJECT_TAG, TEAM_TAG, and ROLE_NAME to match the access-project and access-team tags applied to your target secrets. Run cleanup_resources(iam, policy_arn) to detach the ABAC secret policy and remove the role cleanly.

### code_07_saml_idp_assertion_encryptor.py
Provide a valid UTF-8 (without BOM) SAML metadata XML string along with SAML_PROVIDER_NAME and REGION to register the identity provider and regional sign-in role. Call cleanup_resources(iam, saml_arn, policy_arn) to detach the policy and delete both the SAML role and provider.

### code_08_github_oidc_sub_claim_guard.py
Configure GITHUB_ORG, GITHUB_REPO, and ROLE_NAME so the trust policy locks sub claims strictly to refs/heads/main. Execute cleanup_resources(iam, oidc_arn, policy_arn) to revoke GitHub Actions access and delete the OIDC role, policy, and provider.

### code_09_outbound_jwt_federation_guard.py
Set ALLOWED_AUDIENCE and REGION to enable outbound web identity federation and cap sts:GetWebIdentityToken lifetimes at 300 seconds using ES384. Run cleanup_resources(iam, policy_arn) to delete the guard policy and disable outbound federation across the account.

### code_10_cross_partition_federation_bridge.py
Configure SOURCE_REGION, DEST_PARTITION_REGION, DEST_ROLE_ARN, and SINGLE_AUDIENCE to bridge isolated AWS partitions via single-audience JWT exchange. Call cleanup_resources(creds) immediately after execution to wipe cross-partition session credentials from memory.

### code_11_sts_source_identity_tracker.py
Set APPROVED_SOURCE_IDENTITY, HOP1_ROLE_NAME, and HOP2_ROLE_NAME to enforce immutable caller attribution across a two-hop role chain. Call cleanup_resources(iam) to remove both chained roles in reverse dependency order.

### code_12_transitive_session_tag_enforcer.py
Configure HOP1_ROLE, HOP2_ROLE, and required session tag keys (cost-center and project-id) to propagate ABAC tags across multi-hop role assumptions. Run cleanup_resources(iam) to delete the destination and gateway roles safely.

### code_13_session_policy_privilege_narrower.py
Set BASE_ROLE_NAME, BUCKET_NAME, and the inline read-only session policy document to restrict temporary credentials to the intersection of both policies. Execute cleanup_resources(iam, policy_arn) to detach the broad S3 policy and delete the base role.

### code_14_sts_active_session_revoker.py
Specify COMPROMISED_ROLE_NAME to inject an immediate AWSRevokeOlderSessions inline deny policy conditioned on the current UTC aws:TokenIssueTime. Once the incident is resolved, call cleanup_resources(iam, role_name) to remove the inline revocation policy.

### code_15_ec2_instance_profile_passrole_guard.py
Configure EC2_ROLE_NAME, INSTANCE_PROFILE_NAME, and PASSROLE_GUARD_POLICY to bind an EC2 workload role and restrict iam:PassRole strictly to ://amazonaws.com. Run cleanup_resources(iam, guard_arn) to remove the role from the profile and delete all created IAM resources.

### code_16_data_perimeter_identity_resource_guard.py
Set ORG_ID, TARGET_ROOT_OR_OU_ID, and EXPECTED_VPC_ID from your management account to enforce organization-wide Resource and Network Data Perimeters. Call cleanup_resources(org, policy_id) to detach and delete the Service Control Policy safely.

### code_17_permissions_boundary_delegation_guard.py
Configure DEVELOPER_BOUNDARY_NAME and SUB_ADMIN_ROLE_NAME so delegated team leads can create IAM users under /team-dev/* only when attaching the mandatory permissions boundary. Run cleanup_resources(iam, boundary_arn, sub_pol_arn) to remove the delegated role and both policies.

### code_18_fas_called_via_service_guard.py
Specify BUCKET_NAME and ALLOWED_VPC_ID to enforce VPC-only S3 access while permitting Forward Access Sessions originating from Amazon Athena. Execute cleanup_resources(s3, BUCKET_NAME) to delete the bucket policy and restore default access rules.

### code_19_access_analyzer_external_preview.py
Set ANALYZER_NAME, TEST_BUCKET_NAME, and REGION to validate proposed S3 bucket policies for public or cross-account exposure before deployment. Call cleanup_resources(aa, ANALYZER_NAME) to remove the external access analyzer when no longer needed.

### code_20_access_analyzer_custom_policy_gate.py
Pass your candidate and baseline IAM policy JSON documents into run_ci_cd_policy_gate() to enforce automated syntax, zero-new-access, and prohibited-action checks. This gate is completely stateless and requires zero infrastructure teardown.

### code_21_cloudtrail_least_privilege_generator.py
Configure TARGET_ROLE_NAME, CLOUDTRAIL_ARN, and ACCESS_ROLE_ARN to generate least-privilege IAM policies from 30 days of CloudTrail management logs. Call cleanup_resources(aa, job_id) if you need to cancel an in-progress policy generation job.

### code_22_unused_credentials_rotator_reaper.py
Set MAX_IDLE_DAYS (default 90) and PROTECTED_BREAKGLASS_USER before running the credential audit in dry_run=True mode, then switch dry_run=False to deactivate stale access keys safely. Because key deactivation is non-destructive, administrators can re-enable any deactivated key via iam.update_access_key(..., Status="Active") without infrastructure teardown.

