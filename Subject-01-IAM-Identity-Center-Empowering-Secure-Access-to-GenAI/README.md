![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01: IAM Identity Center — Empowering Secure Access to Generative AI Applications

## Part I: Architecture X-Ray & Threat Controls (code_01 to code_21)

### `code_01_idc_account_instance_bootstrap.py` (Linked Notes: `[1, 3, 5, 16]`) — Account-Level IAM Identity Center Bootstrap Guard
Locks execution to an approved AWS account ID before activating a standalone IAM Identity Center account instance for GenAI workloads, preventing accidental deployment into wrong accounts or duplicate directories. Trade-off: an account instance cannot span multiple AWS Organizations accounts or share per-user billing across member accounts.
- **Async Q&A 1:** *Why choose an Organization instance over an Account instance in production?* It centralizes workforce access across all member accounts and prevents duplicate per-user GenAI subscription charges.
- **Async Q&A 2:** *What happens if the script runs against an unapproved AWS account?* `verify_account_lock()` aborts immediately with a `RuntimeError`.

### `code_02_idc_api_otp_auth_hardening.py` (Linked Notes: `[3, 5]`) — API Email OTP & Production MFA Posture Guard
Enforces strict MFA rules on IAM Identity Center while enabling email one-time passcodes for programmatic API sign-ins, blocking weak lab shortcuts where MFA is disabled in production. Trade-off: higher sign-in friction as users must enroll a FIDO2 security key or TOTP app.
- **Async Q&A 1:** *Why enable `SendEmailOtpForApiUsers`?* Programmatic sign-in and external verification steps rely on email OTP delivery before primary MFA devices are enrolled.
- **Async Q&A 2:** *How does this block a lab MFA bypass in production?* When `IDC_ENV_MODE=PRODUCTION`, `audit_and_apply_posture()` raises a `ValueError` unless `MfaRequirement` is `ALWAYS_ON`.

### `code_03_identity_store_user_group_provision.py` (Linked Notes: `[4, 6]`) — Identity Store User, Group & Membership Provisioner
Idempotently creates the `Qusers` group, registers workforce users with primary work emails, and binds memberships inside AWS Identity Store to prevent orphaned direct permissions. Trade-off: manual API provisioning suits small teams, whereas large enterprises should delegate lifecycle sync to an external IdP via SCIM.
- **Async Q&A 1:** *Why assign GenAI licenses to `Qusers` instead of individual users?* Group assignment enables single-point onboarding and instant offboarding without editing per-user policies.
- **Async Q&A 2:** *How does it prevent duplicate membership errors?* It catches `ConflictException` from `create_group_membership` and returns an existing marker.

### `code_04_scim_inbound_provisioning_guard.py` (Linked Notes: `[2, 6, 16]`) — SCIM v2 Endpoint & Bearer Token Rotation Auditor
Constructs the regional Identity Center SCIM v2 endpoint, audits whether directory users and groups carry external `ExternalIds`, and enforces a 90-day rotation window on SCIM bearer tokens. Trade-off: SCIM synchronization runs near real-time rather than instantaneously depending on the external IdP polling schedule.
- **Async Q&A 1:** *What does missing `ExternalIds` indicate?* The user was created manually in AWS rather than synced automatically from an external IdP like Okta or Entra ID.
- **Async Q&A 2:** *Why audit SCIM bearer token age?* Default SCIM tokens stay valid for up to one year, creating a long exposure window if leaked.

### `code_05_saml_idp_metadata_trust_verifier.py` (Linked Notes: `[2, 6, 14]`) — External SAML 2.0 IdP & GenAI Compatibility Guard
Validates external SAML 2.0 federation settings and generates regional Service Provider ACS and Issuer URLs, explicitly blocking Active Directory Domain Services because Managed AD does not support Trusted Token Issuers. Trade-off: organizations on AD must bridge via a SAML 2.0/OIDC IdP or migrate users into Identity Center.
- **Async Q&A 1:** *Why reject `ACTIVE_DIRECTORY`?* Trusted Token Issuers only support external OIDC/SAML providers or the native Identity Center directory.
- **Async Q&A 2:** *Which two SP values must be exchanged with the IdP?* The regional Assertion Consumer Service (ACS) URL and the Identity Center Issuer URL.

### `code_06_q_developer_profile_bootstrap.py` (Linked Notes: `[4, 7]`) — Amazon Q Developer Profile & IDC Binding Provisioner
Idempotently registers an Amazon Q Developer profile (`codewhisperer` provider) inside IAM Identity Center so developers authenticate via workforce SSO instead of static IAM user keys. Trade-off: developers cannot sign in with standalone Builder IDs once workforce federation is enforced.
- **Async Q&A 1:** *How does Identity Center improve IDE assistant security?* Developers use short-lived OIDC device tokens tied to corporate MFA rather than long-lived IAM credentials.
- **Async Q&A 2:** *What prevents duplicate profiles on retries?* `get_or_register_qdev_app()` paginates `list_applications` by name before calling `create_application`.

### `code_07_q_developer_subscription_enforcer.py` (Linked Notes: `[7]`) — Amazon Q Developer Pro Group Subscription Guard
Binds the `Qusers` group to the Amazon Q Developer profile and verifies active assignment status to prevent `AccessDeniedException` errors in developer IDEs. Trade-off: removing a user from `Qusers` revokes IDE access on the next token refresh rather than mid-request.
- **Async Q&A 1:** *Why do developers get `AccessDeniedException` in VS Code after SSO login?* Authentication proves identity, but Q Developer requires an explicit active application subscription assignment.
- **Async Q&A 2:** *How does it ensure idempotency?* It paginates `list_application_assignments` and skips creation if the `GROUP` principal is already attached.

### `code_08_q_developer_ide_session_policy.py` (Linked Notes: `[1, 7]`) — Q Developer IDE OIDC Device Flow & 90-Day Session Guard
Constructs the OIDC device authorization handshake for IDE plugins and enforces the 90-day maximum session duration specific to Amazon Q Developer. Trade-off: longer 90-day IDE sessions reduce browser login fatigue but require strict endpoint security and immediate user deactivation upon offboarding.
- **Async Q&A 1:** *How does Q Developer IDE session duration differ from the portal?* Standard portal sessions default to 8 hours (max 7 days), whereas Q Developer IDE sessions support up to 90 days.
- **Async Q&A 2:** *Is AWS Console access required for IDE Q Developer?* No; the OIDC device flow authenticates directly against the Identity Center start URL.

### `code_09_q_business_app_provisioner.py` (Linked Notes: `[2, 4, 8, 16]`) — Identity-Aware Amazon Q Business Application Provisioner
Creates an Amazon Q Business application bound natively to IAM Identity Center (`AWS_IAM_IDC`) and polls until `ACTIVE`, ensuring document-level ACLs and user identity propagation. Trade-off: `AWS_IAM_IDC` binding cannot be switched to legacy IAM federation after creation.
- **Async Q&A 1:** *Why prefer `AWS_IAM_IDC` over legacy IAM Federation?* It shares workforce directory sync across multiple Q apps and enables Trusted Identity Propagation.
- **Async Q&A 2:** *How does it avoid duplicate apps on retries?* It paginates `list_applications` by `displayName` before calling `create_application` with a `clientToken`.

### `code_10_q_business_web_experience_guard.py` (Linked Notes: `[4, 8]`) — Q Business Web Experience & Group Subscription Guard
Provisions the hosted Amazon Q Business Web Experience chat portal and binds `Qusers` to a `Q_BUSINESS` subscription tier to prevent unauthorized workspace queries. Trade-off: newly added group members must wait for Identity Center membership propagation before chat access activates.
- **Async Q&A 1:** *What happens if an authenticated user lacks a Q Business subscription?* Q Business denies chat access until their user or group holds an active `Q_BUSINESS` assignment.
- **Async Q&A 2:** *What order must teardown follow?* Delete `create_subscription` first, then `delete_web_experience` to avoid dependency errors.

### `code_11_oidc_jwt_claims_inspector.py` (Linked Notes: `[9, 10]`) — OIDC JWT Payload & Claim Integrity Inspector
Decodes incoming OAuth 2.0/OIDC JWTs and verifies `iss`, `aud`, `sub`, `email`, and `exp` claims before token exchange, catching mismatches early before `InvalidGrantException` occurs in STS. Trade-off: validates structural claims and expiry locally while delegating RS256 JWKS signature verification to Identity Center.
- **Async Q&A 1:** *Which JWT claims matter most for Identity Center mapping?* `iss`, `aud`, `exp`, and either `email` or `sub` for directory user matching.
- **Async Q&A 2:** *What happens when `aud` does not match the custom app?* Identity Center rejects the token exchange because the token was minted for a different client.

### `code_12_idc_trusted_token_issuer_setup.py` (Linked Notes: `[2, 9, 10]`) — IAM Identity Center Trusted Token Issuer Provisioner
Registers an external OIDC provider as a Trusted Token Issuer inside IAM Identity Center and maps `email` or `sub` (`ExternalId`) to Identity Store users. Trade-off: `email` mapping requires unique primary emails across users, while `ExternalId` mapping requires prior SCIM sync of subject IDs.
- **Async Q&A 1:** *When map `sub` to `ExternalId` instead of `email`?* When users sync via SCIM and emails may change or lack uniqueness.
- **Async Q&A 2:** *How does Identity Center fetch signing keys?* Via `OPEN_ID_DISCOVERY` querying `.well-known/openid-configuration`.

### `code_13_oauth_custom_managed_app_creator.py` (Linked Notes: `[9, 11]`) — OAuth 2.0 Customer Managed Application Provisioner
Provisions a custom OAuth 2.0 app inside Identity Center with `Do not require assignments` and `Visibility: DISABLED`, binding the Trusted Token Issuer and `aud` claim. Trade-off: initial setup attaches an account-level `:root` actor policy that must immediately be tightened in the next step.
- **Async Q&A 1:** *Why disable `Require assignments` on the custom OAuth app?* Users authenticate at the external IdP first; blocking un-assigned users at the OAuth bridge breaks dynamic federation.
- **Async Q&A 2:** *Why hide the custom app from the SSO portal?* It acts purely as a backend token-exchange broker rather than a user-facing launcher icon.

### `code_14_bootstrap_iam_principal_restrictor.py` (Linked Notes: `[11, 13]`) — Bootstrap IAM Role Principal Least-Privilege Lock
Replaces broad `:root` principals on the custom app's IAM authentication policy with a dedicated `BootstrapRole` ARN for `sso-oauth:CreateTokenWithIAM`. Trade-off: redeploying the backend stack with a new bootstrap role name requires updating this actor policy or token exchange fails.
- **Async Q&A 1:** *Why is mutual consent required for `CreateTokenWithIAM`?* Both the calling IAM role and the custom app's resource actor policy must explicitly allow `sso-oauth:CreateTokenWithIAM`.
- **Async Q&A 2:** *How does it block privilege escalation?* `validate_bootstrap_role_arn()` rejects any ARN ending in `:root` or belonging to another AWS account.

### `code_15_trusted_identity_propagation_binder.py` (Linked Notes: `[9, 11, 14]`) — Trusted Identity Propagation Scope Binder
Binds the custom OAuth 2.0 app to Amazon Q Business using `qbusiness:conversations:access` to enable Trusted Identity Propagation while blocking unintended downstream service access. Trade-off: adding new downstream GenAI capabilities requires updating authorized target scopes first.
- **Async Q&A 1:** *What does Trusted Identity Propagation solve?* It carries end-user Identity Center context through STS credentials so Q Business enforces document ACLs without static keys.
- **Async Q&A 2:** *What if `qbusiness:conversations:access` is omitted?* Downstream `ChatSync` requests fail due to missing target authorization.

### `code_16_tip_six_point_diagnostic_auditor.py` (Linked Notes: `[12]`) — Six-Point Trusted Identity Propagation Pre-Flight Auditor
Validates six integration checkpoints before live traffic hits the portal: OIDC `.well-known` URI, custom app `ENABLED` status, IAM actor policy, `qbusiness:conversations:access` scope, Trusted Token Issuer, and `aud` alignment. Trade-off: verifies AWS control-plane configuration rather than simulating a live browser login.
- **Async Q&A 1:** *Why audit all six checkpoints together?* Token exchange requires end-to-end alignment across OIDC discovery, JWT `aud`, TTI mapping, IAM policy, and target scopes.
- **Async Q&A 2:** *Does this auditor mutate live resources?* No; it uses strictly read-only `describe_*`, `get_*`, and `list_*` calls.

### `code_17_sts_token_exchange_session_broker.py` (Linked Notes: `[9, 13]`) — Identity-Enhanced STS Token Exchange Broker
Executes the two-step token exchange via `sso-oidc:CreateTokenWithIAM` and `sts:AssumeRole` with `ProvidedContexts` to mint short-lived identity-enhanced IAM credentials. Trade-off: `CreateTokenWithIAM` rejects any JWT submitted more than once, forcing OIDC token refresh before re-exchange.
- **Async Q&A 1:** *How does an identity-enhanced role session differ from standard `AssumeRole`?* It embeds the user's Identity Center context inside `ProvidedContexts` for downstream user-level authorization.
- **Async Q&A 2:** *What if the bootstrap role lacks `sts:SetContext`?* `AssumeRole` with `ProvidedContexts` fails with `AccessDenied`.

### `code_18_q_business_chatsync_tip_client.py` (Linked Notes: `[9, 13, 14]`) — Identity-Aware Amazon Q Business `ChatSync` Client
Sends user prompts to Amazon Q Business via `ChatSync` using identity-enhanced STS credentials with prompt length validation and UUID `clientToken` deduplication. Trade-off: `ChatSync` blocks until the full response completes rather than streaming tokens incrementally.
- **Async Q&A 1:** *Why does `ChatSync` require identity-enhanced credentials from a custom app?* Without propagated user context, Q Business cannot resolve user-authorized document ACLs.
- **Async Q&A 2:** *How does it prevent duplicate threads on retries?* It sends a fresh UUID `clientToken` on every `chat_sync` call.

### `code_19_cdk_tip_role_pair_stack.py` (Linked Notes: `[9, 13]`) — Bootstrap & Identity-Enhanced IAM Role Pair Provisioner
Provisions the two-tier `BootstrapRole` and `IdentityEnhancedRole` chain matching the CDK `AssetsStack` pattern, granting `sts:SetContext` strictly to the bootstrap role. Trade-off: managing two linked IAM trust policies means changing the bootstrap role ARN requires updating the custom app's actor policy.
- **Async Q&A 1:** *Why separate `BootstrapRole` from `IdentityEnhancedRole`?* The bootstrap role only exchanges OIDC tokens, isolating actual Q Business permissions behind user-context assumption.
- **Async Q&A 2:** *Which STS action enables passing Identity Center context?* `sts:SetContext` on both the bootstrap role's identity policy and the identity role's trust policy.

### `code_20_oidc_token_refresh_timer_guard.py` (Linked Notes: `[13]`) — Single-Use JWT Replay Guard & Pre-Expiry Refresh Timer
Enforces single-use SHA-256 tracking on OIDC JWTs and calculates a proactive token refresh trigger 60 seconds before STS credentials expire. Trade-off: requires maintaining a short-lived spent-token ledger and timer loop in memory instead of caching static keys.
- **Async Q&A 1:** *Why refresh 60 seconds before STS expiry?* Each JWT can only be redeemed once via `CreateTokenWithIAM`, so the app must fetch a fresh JWT via refresh token before keys expire.
- **Async Q&A 2:** *What happens if a cached JWT is replayed?* Identity Center rejects the duplicate assertion with `InvalidGrantException`.

### `code_21_master_genai_idc_teardown.py` (Linked Notes: `[1, 3, 15]`) — Reverse-Order GenAI & Identity Center Master Teardown Kill-Switch
Removes all GenAI and Identity Center resources in dependency order—Q Business app and Q Developer profile first, then CloudFormation stacks with waiters, and optionally the Identity Center instance—behind a `CONFIRM_MASTER_TEARDOWN=true` guard. Trade-off: deleting the Identity Center instance automatically cascades and wipes all linked Trusted Token Issuers and custom OAuth apps.
- **Async Q&A 1:** *Why delete Q Business and Q Developer before the Identity Center instance?* Removing dependent GenAI apps first prevents orphaned subscriptions and dependency lock errors.
- **Async Q&A 2:** *What happens to custom OAuth apps when the IDC instance is deleted?* AWS automatically deletes all custom apps and Trusted Token Issuers tied to that instance.
---

## Part II: Production Control, Mutation & Kill-Switch Manual (code_01 to code_21)

### `code_01_idc_account_instance_bootstrap.py` — Runtime & Teardown Control
Configure `EXPECTED_ACCOUNT_ID` (12-digit AWS account ID), `AWS_REGION`, and `IDC_INSTANCE_NAME` before execution to lock directory creation to the target environment. Setting `AUTO_CLEANUP=true` triggers `cleanup_resources()`, deleting only newly created account instances while leaving pre-existing directories untouched.

### `code_02_idc_api_otp_auth_hardening.py` — Runtime & Teardown Control
Set `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `IDC_INSTANCE_ARN`, and `IDC_ENV_MODE` (`PRODUCTION` for strict FIDO2/TOTP enforcement or `LAB` for relaxed testing) prior to execution. Running with `AUTO_CLEANUP=true` calls `cleanup_resources()` to disable email OTP and revert authentication posture to the strict MFA baseline.

### `code_03_identity_store_user_group_provision.py` — Runtime & Teardown Control
Define `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `IDENTITY_STORE_ID`, `Q_GROUP_NAME` (default `Qusers`), and `Q_USER_EMAIL` to provision workforce directory identities idempotently. Setting `AUTO_CLEANUP=true` executes `cleanup_resources()` in reverse dependency order—removing group membership first, then the user, and finally the group.

### `code_04_scim_inbound_provisioning_guard.py` — Runtime & Teardown Control
Provide `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `IDENTITY_STORE_ID`, `SCIM_TOKEN_ISSUED_EPOCH`, and `SCIM_TOKEN_MAX_AGE_DAYS` (default `90`) to audit SCIM v2 sync status and token rotation compliance. Enabling `AUTO_CLEANUP=true` invokes `cleanup_resources()` to purge cached directory audit results and token timestamps from memory.

### `code_05_saml_idp_metadata_trust_verifier.py` — Runtime & Teardown Control
Supply `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `IDP_SOURCE_TYPE` (`EXTERNAL_SAML`), and `IDP_ISSUER_URI` to generate regional Service Provider ACS/Issuer endpoints and block incompatible Active Directory sources. Setting `AUTO_CLEANUP=true` runs `cleanup_resources()` to clear SAML metadata caches immediately after verification.

### `code_06_q_developer_profile_bootstrap.py` — Runtime & Teardown Control
Set `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `IDC_INSTANCE_ARN`, and `QDEV_PROFILE_NAME` before execution to register or verify the Amazon Q Developer profile inside IAM Identity Center. Running with `AUTO_CLEANUP=true` calls `cleanup_resources()` to delete newly registered profiles while leaving pre-existing profiles intact.

### `code_07_q_developer_subscription_enforcer.py` — Runtime & Teardown Control
Configure `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `QDEV_APP_ARN`, and `Q_GROUP_ID` (`Qusers` group ID) to enforce active Pro seat assignments for developer IDEs. Enabling `AUTO_CLEANUP=true` triggers `cleanup_resources()` to revoke newly created group assignments via `delete_application_assignment`.

### `code_08_q_developer_ide_session_policy.py` — Runtime & Teardown Control
Provide `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `QDEV_APP_ARN`, `IDC_PORTAL_URL`, and `QDEV_MAX_SESSION_DAYS` (1 to 90) to validate OIDC device flow endpoints and IDE session duration compliance. Setting `AUTO_CLEANUP=true` invokes `cleanup_resources()` to reset session policy snapshots back to the 8-hour portal baseline.

### `code_09_q_business_app_provisioner.py` — Runtime & Teardown Control
Supply `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `QBUS_APP_NAME`, and `IDC_INSTANCE_ARN` to create an `AWS_IAM_IDC` Amazon Q Business application and poll until `ACTIVE`. Setting `AUTO_CLEANUP=true` executes `cleanup_resources()` to delete newly provisioned Q Business applications.

### `code_10_q_business_web_experience_guard.py` — Runtime & Teardown Control
Configure `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `QBUS_APP_ID`, and `Q_GROUP_ID` to deploy the hosted Q Business Web Experience portal and attach a `Q_BUSINESS` group subscription. Enabling `AUTO_CLEANUP=true` runs `cleanup_resources()` in reverse order—deleting the subscription binding first and the web experience second.

### `code_11_oidc_jwt_claims_inspector.py` — Runtime & Teardown Control
Set `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `OIDC_AUTHORITY_URL`, `OIDC_CLIENT_ID`, and `JWT` to decode and verify incoming OIDC token claims and expiration before exchange. Running with `AUTO_CLEANUP=true` invokes `cleanup_resources()` to purge decoded JWT claims and sensitive token attributes from memory.

### `code_12_idc_trusted_token_issuer_setup.py` — Runtime & Teardown Control
Configure `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `IDC_INSTANCE_ARN`, `TTI_NAME`, `OIDC_AUTHORITY_URL`, and `TTI_MAP_MODE` (`EMAIL` or `EXTERNAL_ID`) to register the external OIDC issuer in Identity Center. Setting `AUTO_CLEANUP=true` calls `cleanup_resources()` to delete newly registered Trusted Token Issuers.

### `code_13_oauth_custom_managed_app_creator.py` — Runtime & Teardown Control
Provide `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `IDC_INSTANCE_ARN`, `CUSTOM_OAUTH_APP_NAME`, `TTI_ARN`, and `OIDC_AUD_VALUE` to create the hidden customer-managed OAuth 2.0 application. Enabling `AUTO_CLEANUP=true` triggers `cleanup_resources()` to remove newly provisioned custom OAuth applications.

### `code_14_bootstrap_iam_principal_restrictor.py` — Runtime & Teardown Control
Supply `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `IDC_APPLICATION_ARN`, and `BOOTSTRAP_ROLE_ARN` to lock the custom application's `CreateTokenWithIAM` actor policy strictly to the backend bootstrap role. Setting `AUTO_CLEANUP=true` runs `cleanup_resources()` to swap the active principal with `QuarantineEmptyRole`, halting all token exchanges.

### `code_15_trusted_identity_propagation_binder.py` — Runtime & Teardown Control
Define `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `IDC_APPLICATION_ARN`, `TRUSTED_PROVIDER_ARN`, and `TIP_ACCESS_SCOPE` (`qbusiness:conversations:access`) to authorize downstream Trusted Identity Propagation. Running with `AUTO_CLEANUP=true` calls `cleanup_resources()` to delete the access scope binding immediately.

### `code_16_tip_six_point_diagnostic_auditor.py` — Runtime & Teardown Control
Set `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `IDC_INSTANCE_ARN`, `IDC_APPLICATION_ARN`, `OIDC_AUTHORITY_URL`, and `OIDC_AUD_VALUE` to run the read-only six-point Trusted Identity Propagation pre-flight check. Running with `AUTO_CLEANUP=true` triggers `cleanup_resources()` to purge the audit report dictionary from memory.

### `code_17_sts_token_exchange_session_broker.py` — Runtime & Teardown Control
Configure `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `IDC_APPLICATION_ARN`, `IDENTITY_ROLE_ARN`, and `JWT` to mint short-lived identity-enhanced STS credentials via `CreateTokenWithIAM` and `AssumeRole`. Enabling `AUTO_CLEANUP=true` calls `cleanup_resources()` to wipe temporary credentials and identity context assertions from memory.

### `code_18_q_business_chatsync_tip_client.py` — Runtime & Teardown Control
Provide `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `QBUS_APP_ID`, and `Q_CHAT_PROMPT` under an active identity-enhanced session to query Amazon Q Business with user-level ACL enforcement. Setting `AUTO_CLEANUP=true` invokes `cleanup_resources()` to delete the generated conversation thread via `delete_conversation`.

### `code_19_cdk_tip_role_pair_stack.py` — Runtime & Teardown Control
Supply `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `BOOTSTRAP_ROLE_NAME`, `IDENTITY_ROLE_NAME`, and `IDC_APPLICATION_ARN` to provision the two-tier IAM role chain with `sts:SetContext` trust boundaries. Enabling `AUTO_CLEANUP=true` executes `cleanup_resources()` in reverse order—deleting `IdentityEnhancedRole` inline policies and role first, then `BootstrapRole`.

### `code_20_oidc_token_refresh_timer_guard.py` — Runtime & Teardown Control
Configure `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `JWT`, `STS_EXP_EPOCH`, and `REFRESH_LEAD_SECONDS` (default `60`) to block single-use JWT replay and schedule pre-expiry token refreshes. Running with `AUTO_CLEANUP=true` calls `cleanup_resources()` to clear the SHA-256 spent-token ledger and timer state.

### `code_21_master_genai_idc_teardown.py` — Runtime & Teardown Control
Set `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `QBUS_APP_ID`, `QDEV_APP_ARN`, `CDK_ASSETS_STACK`, `BASE_LAB_STACK`, and `IDC_INSTANCE_ARN` to execute full reverse-order teardown; the script defaults to `DRY_RUN_SAFE` unless `CONFIRM_MASTER_TEARDOWN=true` (and optionally `DELETE_IDC_INSTANCE=true`) is explicitly passed.

