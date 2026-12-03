# Subject-04: Delegate Access Across AWS Accounts Using IAM Roles

> **Architect & Owner:** MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)

## Part I: Architect X-Ray (code_01 - code_22)

### code_01_cross_account_s3_role_delegation.py
Establishes a cross-account IAM role granting temporary, least-privilege S3 access to a trusted source account without sharing long-term keys. Enforces TLS-only transport and blocks object deletion (s3:DeleteObject). Trade-off: assuming the role suspends the caller's original account permissions for the session.
* **Q1:** *Why avoid s3:*?* Prevents a compromised source identity from wiping buckets or altering bucket policies.
* **Q2:** *Can root switch roles in the console?* No, AWS blocks root users from console role switching.

### code_02_external_id_confused_deputy_guard.py
Prevents the cross-account confused deputy problem when delegating read-only audit access to third-party vendors via a cryptographically random sts:ExternalId. Trade-off: operational coupling requires synchronizing ID rotations with the vendor.
* **Q1:** *Is sts:ExternalId encrypted?* No, anyone with iam:GetRole can view it; security relies on tenant uniqueness.
* **Q2:** *Does AWS Console support ExternalId?* No, callers must use the sts:AssumeRole API or CLI.

### code_03_mfa_enforced_assume_role_guard.py
Protects sensitive EC2 stop/start actions behind an IAM role requiring fresh MFA (aws:MultiFactorAuthPresent and age < 900s). Trade-off: automated CI/CD pipelines cannot assume this role directly.
* **Q1:** *Does MultiFactorAuthPresent persist after AssumeRole?* No, it is validated only at assumption time.
* **Q2:** *Can FIDO2 passkeys pass MFA into CLI AssumeRole?* No, CLI AssumeRole requires a TOTP token.

### code_04_centralized_member_root_lockdown.py
Enables centralized root access management in AWS Organizations and registers a security account as delegated administrator, stripping standalone member root credentials. Trade-off: member teams must request temporary root sessions centrally.
* **Q1:** *Can a member account enable this?* No, only the Organizations management account can enable it.
* **Q2:** *What happens upon deregistering the delegated admin?* Member accounts stay locked; the old admin loses central root rights.

### code_05_assume_root_emergency_unlock.py
Uses sts:AssumeRoot from a regional STS endpoint with S3UnlockBucketPolicy to delete lockout S3 bucket policies via a 15-minute scoped root session. Trade-off: fails on global STS endpoints or if called by a root user.
* **Q1:** *Does global STS support AssumeRoot?* No, a regional STS endpoint is mandatory.
* **Q2:** *How to audit AssumeRoot actions?* Correlate accessKeyId across management and member CloudTrail logs.

### code_06_abac_tag_based_secret_guard.py
Enforces ABAC on Secrets Manager by matching access-project and access-team tags while denying access-* tag mutations. Trade-off: untagged or mistagged secrets become completely inaccessible.
* **Q1:** *Why deny TagResource on access-*?* Prevents developers from relabeling tags to read other teams' secrets.
* **Q2:** *Are IAM role tag keys case-sensitive?* No, they are case-insensitive and overwrite on mismatch.

### code_07_saml_idp_assertion_encryptor.py
Registers a SAML 2.0 IdP and creates a federated role locked to a regional AWS SAML endpoint (SAML:aud) with session tags and source identity support. Trade-off: external IdP URLs must match the exact regional endpoint.
* **Q1:** *Why must SAML metadata be UTF-8 without BOM?* IAM rejects BOM-prefixed XML with a parse error.
* **Q2:** *What path is needed for assertion encryption?* Append /acs/IdP-ID to the sign-in endpoint and SAML:aud.

### code_08_github_oidc_sub_claim_guard.py
Configures a GitHub Actions OIDC provider and locks the role trust policy to an exact sub claim (repo:org/repo:ref:refs/heads/main). Trade-off: feature branches require separate non-production roles.
* **Q1:** *Why require a sub claim on GitHub OIDC?* Prevents cross-tenant impersonation from external GitHub repositories.
* **Q2:** *What clock-skew tolerance does IAM allow on OIDC JWTs?* Up to five minutes past the exp claim.

### code_09_outbound_jwt_federation_guard.py
Enables outbound identity federation and restricts sts:GetWebIdentityToken to mint 300-second ES384 JWTs for specific audiences without static API keys. Trade-off: works only on regional STS endpoints.
* **Q1:** *Why pair Null check with ForAllValues:StringEquals?* Prevents bypass when the audience list is empty.
* **Q2:** *Which signing algorithms are supported?* ES384 (recommended), ES256, and RS256.

### code_10_cross_partition_federation_bridge.py
Bridges AWS partition boundaries (aws to aws-us-gov/aws-cn) by minting a single-audience source JWT and exchanging it via unsigned AssumeRoleWithWebIdentity. Trade-off: destination SCPs/RCPs can revoke active sessions instantly.
* **Q1:** *Why send the destination call unsigned?* The destination partition verifies the source OIDC JWT signature directly.
* **Q2:** *Does this work within the same partition?* No, same-partition delegation must use standard AssumeRole.

### code_11_sts_source_identity_tracker.py
Enforces an immutable sts:SourceIdentity stamp across a two-hop role chain so original caller identity persists in CloudTrail logs. Trade-off: roles requiring SourceIdentity cannot be assumed via console role switching.
* **Q1:** *Can SourceIdentity be altered on the second hop?* No, it is immutable once set and fails with AccessDenied.
* **Q2:** *What naming rules apply?* 2-256 chars ([a-zA-Z_0-9+=,.@-]), never starting with aws:.

### code_12_transitive_session_tag_enforcer.py
Locks multi-hop role chaining by requiring cost-center and project-id session tags marked as TransitiveTagKeys to propagate ABAC metadata. Trade-off: chained role sessions are capped at 1 hour (DurationSeconds <= 3600).
* **Q1:** *Do transitive tags override static destination role tags?* Yes, incoming transitive session tags take precedence.
* **Q2:** *Does GetFederationToken support TransitiveTagKeys?* No, it supports only non-transitive session tags.

### code_13_session_policy_privilege_narrower.py
Narrows a broad S3 role to read-only during sts:AssumeRole by passing an inline session policy (permission intersection). Trade-off: session policies count toward the 4,096-byte STS token size limit.
* **Q1:** *Can a session policy expand role permissions?* No, effective access is strictly the intersection of both policies.
* **Q2:** *What happens if GetFederationToken omits a session policy?* The session starts with zero identity permissions.

### code_14_sts_active_session_revoker.py
Injects AWSRevokeOlderSessions inline deny policy conditioned on aws:TokenIssueTime to immediately invalidate leaked temporary credentials. Trade-off: disconnects all active users sharing that role.
* **Q1:** *Does this revoke service-linked or Identity Center roles?* No, Identity Center sessions must be revoked centrally.
* **Q2:** *Why might CLI calls still fail after re-authenticating?* Users must clear cached tokens in ~/.aws/cli/cache.

### code_15_ec2_instance_profile_passrole_guard.py
Provisions an EC2 instance profile and restricts iam:PassRole via iam:PassedToService: ://amazonaws.com and exact role ARN. Trade-off: replacing a role in an active profile can take up to 1 hour unless reassociated.
* **Q1:** *How many roles fit in one instance profile?* Strictly one role per profile.
* **Q2:** *Does PassRole appear as its own CloudTrail event?* No, audit it via RunInstances or CreateFunction.

### code_16_data_perimeter_identity_resource_guard.py
Deploys an Organizations SCP enforcing aws:ResourceOrgID and aws:SourceVpc data perimeters while exempting aws:ViaAWSService and aws:PrincipalIsAWSService. Trade-off: external SaaS resources require explicit ARN exemptions.
* **Q1:** *Why exempt aws:PrincipalIsAWSService?* AWS background services originate outside your VPC.
* **Q2:** *Do SCPs restrict the management account?* No, SCPs apply only to member accounts and OUs.

### code_17_permissions_boundary_delegation_guard.py
Delegates IAM user creation under /team-dev/* by requiring CompanyDeveloperMaxBoundary and blocking boundary removal. Trade-off: new AWS services must be added to the shared boundary centrally.
* **Q1:** *Does a boundary block direct same-account bucket policies?* No, explicit resource-based grants still apply unless denied.
* **Q2:** *Can service-linked roles have permissions boundaries?* No, AWS prohibits boundaries on service-linked roles.

### code_18_fas_called_via_service_guard.py
Protects an S3 bucket with a VPC restriction while exempting Forward Access Sessions (aws:CalledVia: ["://amazonaws.com"]). Trade-off: any VPC user permitted to query Athena can read through that chain.
* **Q1:** *Why does aws:SourceVpc fail during Athena queries?* SourceVpc does not propagate across Forward Access Sessions.
* **Q2:** *Difference between CalledViaFirst and CalledViaLast?* First is the entry service; Last is the immediate downstream caller.

### code_19_access_analyzer_external_preview.py
Simulates proposed S3 bucket policies via CreateAccessPreview to detect public or cross-account leaks (isPublic) before deployment. Trade-off: requires an active regional analyzer and short polling latency.
* **Q1:** *Does CreateAccessPreview alter live bucket policies?* No, it runs purely in a dry-run sandbox.
* **Q2:** *Why create analyzers in every active region?* Analyzers evaluate regional resources only within their own region.

### code_20_access_analyzer_custom_policy_gate.py
Combines ValidatePolicy with Zelkova CheckNoNewAccess and CheckAccessNotGranted to block privilege expansion in CI/CD. Trade-off: incurs per-API billing and cannot evaluate live keys like aws:PrincipalOrgID.
* **Q1:** *How does CheckNoNewAccess handle ambiguous conditions?* It fails closed (FAIL) when zero new access cannot be proven.
* **Q2:** *Why assign unique Sid values to statements?* Speeds up debugging by pinpointing exact failing statements.

### code_21_cloudtrail_least_privilege_generator.py
Runs StartPolicyGeneration over 30 days of CloudTrail management events to synthesize least-privilege policies for broad roles. Trade-off: excludes S3 data events and iam:PassRole, requiring manual review.
* **Q1:** *Why are S3 object reads missing from generated policies?* Policy generation analyzes CloudTrail management events only.
* **Q2:** *How long do generated policies persist?* Up to seven days before expiring.

### code_22_unused_credentials_rotator_reaper.py
Audits IAM users and roles idle for 90+ days, deactivating stale keys (Status="Inactive") while exempting EmergencyBreakGlassAdmin. Trade-off: annual batch jobs need explicit exemptions.
* **Q1:** *Why deactivate keys before deleting them?* Deactivation is reversible if a legacy workload breaks.
* **Q2:** *Why skip /aws-service-role/ roles?* Service-linked roles are managed by parent AWS services.
