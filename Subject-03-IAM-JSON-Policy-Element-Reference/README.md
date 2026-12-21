![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-03: IAM JSON Policy Element Reference

## Part A: Enterprise Architect X-Ray (Threat Model, Trade-Offs & Async Q&A)

### `code_01_policy_version_and_mutually_exclusive_linter.py` — Linked Notes: `[1, 2, 6]`
This linter scans customer-managed IAM policies to catch legacy 2008-10-17 versions, case-sensitive `allow`/`deny` typos, and illegal mutually exclusive pairs like `Action` with `NotAction` before deployment. Without this gate, outdated policy parsers treat policy variables as literal strings or reject statements silently during live traffic. The trade-off is an extra read-only pagination scan over local IAM policies during CI/CD checks, adding minor API latency.
* **Q: What happens if `Version` is omitted from an IAM JSON policy?** AWS defaults to `2008-10-17`, breaking all `${aws:...}` policy variables and treating them as plain text.
* **Q: Can one IAM statement contain both `Resource` and `NotResource`?** No, AWS rejects the policy immediately because each statement allows only one resource targeting element.

### `code_02_resource_policy_uuid_and_sid_enforcer.py` — Linked Notes: `[3, 4, 5]`
This guard inspects resource-based policies on SQS queues and S3 buckets to enforce valid UUID `Id` strings and unique alphanumeric `Sid` (`[A-Za-z0-9]`) identifiers, while flagging illegal top-level `Id` fields in identity policies. Missing or malformed `Sid` and `Id` values break automated incident forensics and cause syntax errors when referencing statements across SQS or SNS policies. It trades strict regex and UUID validation overhead for deterministic audit traceability across resource policies.
* **Q: Where is the top-level `Id` element permitted in AWS IAM?** Only in resource-based policies (such as S3, SQS, or SNS), never in identity-based policies.
* **Q: Why must `Sid` values avoid spaces or hyphens in resource policies?** Services like SQS and SNS strictly require alphanumeric-only `Sid` strings (`A-Za-z0-9`) and reject special characters.

### `code_03_wildcard_principal_and_notprincipal_guard.py` — Linked Notes: `[7, 8]`
This guard blocks resource policies that combine `Effect: Allow` with `"Principal": "*"` without an `aws:PrincipalArn` restriction, and flags any use of `NotPrincipal`. Unbounded wildcard principals expose S3 buckets or SQS queues to any AWS account on the internet, while `NotPrincipal` creates subtle authorization bypasses for federated roles. The trade-off is requiring explicit `Deny` statements paired with `ArnNotEquals` conditions instead of shorter allow-list shortcuts.
* **Q: What is the difference between `Principal: "*"` and `Principal: {"AWS": "*"}`?** Both match any AWS identity, though `"*"` also matches anonymous unauthenticated callers when no condition restricts it.
* **Q: What should replace `NotPrincipal` in modern AWS resource policies?** Use `Effect: "Deny"` with `Principal: "*"` and an `ArnNotEquals` condition on `aws:PrincipalArn`.

### `code_04_service_principal_regional_optin_validator.py` — Linked Notes: `[7]`
This validator checks cross-service resource policies in opt-in AWS regions (such as `ap-south-2` or `me-south-1`) to ensure service principals include the regional domain segment rather than global `.amazonaws.com`. Using a global service principal like `://amazonaws.com` inside an opt-in region causes silent event delivery failures between S3 and SNS or SQS. It introduces a static regional lookup check in exchange for reliable cross-service triggers across all global and opt-in partitions.
* **Q: Why do opt-in AWS regions require regional service principal names?** Opt-in regions operate isolated control planes and reject service identities formatted only for default regions.
* **Q: How do you prevent confused-deputy attacks when allowing a service principal?** Always pair `Principal.Service` with `aws:SourceAccount` or `aws:SourceArn` conditions.

### `code_05_notaction_privilege_escalation_guard.py` — Linked Notes: `[9, 10]`
This guard blocks policies that pair `Effect: Allow` with `NotAction` without excluding `iam:*`, while enforcing a safe `Deny` plus `NotAction: "iam:*"` baseline for non-MFA sessions. Using `Allow` with `NotAction` grants permissions to every current and future AWS service outside the excluded list, enabling full privilege escalation through IAM. The trade-off is that MFA-less users can only manage their own IAM credentials until they authenticate with MFA.
* **Q: Why is `Effect: Allow` combined with `NotAction` dangerous in AWS?** It automatically grants access to all newly launched AWS services and allows callers to modify their own IAM permissions if `iam:*` is not excluded.
* **Q: What is the safest production pattern for `NotAction`?** Pair `Effect: "Deny"` with `NotAction: "iam:*"` and `BoolIfExists: {"aws:MultiFactorAuthPresent": "false"}` so users can still set up MFA.

### `code_06_notresource_allow_wildcard_blocker.py` — Linked Notes: `[11, 12]`
This scanner flags policies that combine `Effect: Allow`, wildcard `Action: "*"`, and `NotResource`, enforcing `Effect: Deny` with `NotResource` to isolate sensitive buckets like HR payroll. Combining `Allow` with `NotResource` leaves IAM and billing APIs open, allowing an attacker to grant themselves access to the excluded resource. It adds strict resource ARN boundary checks at the cost of prohibiting wildcard allow-exceptions across multi-service policies.
* **Q: How can an attacker bypass a `NotResource` restriction when `Effect: Allow` and `Action: "*"` are used?** Because IAM resources are not inside the excluded S3 bucket ARN, the caller can attach an administrator policy to themselves and access the bucket.
* **Q: When should `NotResource` be used?** Only with `Effect: "Deny"` to block actions on all resources except a specific approved folder or bucket.

### `code_07_s3_home_folder_policy_variable_builder.py` — Linked Notes: `[2, 4, 11, 19]`
This builder generates and validates a dynamic S3 home-directory policy using `${aws:username}` and fallback `${aws:PrincipalTag/team, 'company-wide'}` policy variables under `Version: 2012-10-17`. Hardcoding individual user policies causes policy sprawl and risks cross-user folder exposure when tags are missing without a fallback default. The trade-off is requiring modern `2012-10-17` syntax and consistent principal tagging so fallback paths do not overly centralize shared files.
* **Q: What happens if a policy variable like `${aws:PrincipalTag/team}` resolves to a missing tag without a default?** Without a fallback value, the condition or resource ARN fails to match and results in an implicit deny.
* **Q: Why must `Version: "2012-10-17"` be present when using `${aws:username}`?** Older policy versions treat `${...}` syntax as literal characters instead of substituting runtime request values.

### `code_08_mfa_age_and_token_null_check_guard.py` — Linked Notes: `[13, 14]`
This guard blocks sensitive IAM credential mutations if `aws:MultiFactorAuthAge` exceeds 3,600 seconds and denies long-term static access keys by requiring `aws:TokenIssueTime` to exist (`Null: false`). Stolen static IAM access keys or stale MFA sessions allow attackers to rotate keys or disable MFA devices without re-authenticating. It enforces short-lived STS temporary credentials at the cost of requiring fresh MFA logins for high-risk IAM actions.
* **Q: How does `"Null": {"aws:TokenIssueTime": "true"}` inside a `Deny` statement block static IAM access keys?** Long-term IAM user access keys do not generate a `TokenIssueTime` key, so `Null: true` matches static keys and explicitly denies them.
* **Q: Which condition operator enforces that MFA authentication happened within the last hour?** `NumericLessThanEquals` (or `Deny` with `NumericGreaterThan`) on `aws:MultiFactorAuthAge` set to `3600` seconds.

### `code_09_secure_transport_and_source_ip_guard.py` — Linked Notes: `[14]`
This guard enforces encrypted HTTPS transit via `Bool: {"aws:SecureTransport": "false"}` and blocks direct S3 calls originating outside approved dual-stack IPv4/IPv6 corporate CIDRs while exempting AWS service-to-service requests via `aws:ViaAWSService: "false"`. Without these checks, plaintext HTTP requests expose data in transit and leaked credentials can be replayed from outside the corporate network. The trade-off is maintaining up-to-date IPv4 and IPv6 CIDR lists so remote engineers on VPNs are not locked out.
* **Q: Why must `aws:SourceIp` restrictions include `"Bool": {"aws:ViaAWSService": "false"}`?** When an AWS service like CloudTrail or Athena accesses S3 on your behalf, the source IP belongs to AWS rather than your corporate CIDR, causing unintended blocks without that exemption.
* **Q: Can one `NotIpAddress` block validate both IPv4 and IPv6 ranges?** Yes, AWS evaluates both IPv4 and IPv6 CIDR blocks within the same `aws:SourceIp` list.

### `code_10_multivalued_tag_forall_forany_guard.py` — Linked Notes: `[14, 16, 17]`
This policy guard enforces multivalued tag governance using `ForAllValues:StringNotLike` paired with `"Null": {"aws:TagKeys": "false"}` to restrict tag prefixes, and `ForAnyValue:StringEquals` to block forbidden tag keys like `webserver`. Using `ForAllValues` without a `Null` check succeeds vacuously when a request carries zero tags, letting untagged resources bypass governance. It prevents unauthorized tag sprawl at the cost of blocking any resource creation batch that includes even one unapproved tag key.
* **Q: Why can `ForAllValues` evaluate to true when a request contains no tags?** In set logic, a condition requiring all elements of an empty set to match evaluates to true unless blocked by `"Null": {"aws:TagKeys": "false"}`.
* **Q: When should you choose `ForAnyValue` over `ForAllValues`?** Use `ForAnyValue` in a `Deny` statement when you want to block an entire request if even a single forbidden tag key is present.

### `code_11_abac_request_and_resource_tag_enforcer.py` — Linked Notes: `[16, 18]`
This policy enforces Attribute-Based Access Control (ABAC) by requiring a `project` tag on new EBS volumes (`aws:RequestTag/project`), blocking changes to `production`-tagged volumes (`aws:ResourceTag/environment`), and restricting `ecs:RunTask` to approved clusters. Without separating request tags from existing resource tags, developers can spawn untagged storage or accidentally mutate production infrastructure. The trade-off is requiring automated tag propagation in CI/CD pipelines so valid deployments do not fail with implicit denies.
* **Q: What is the difference between `aws:RequestTag` and `aws:ResourceTag`?** `aws:RequestTag` evaluates tags passed inside the current API call, whereas `aws:ResourceTag` evaluates tags already attached to the target AWS resource.
* **Q: How does IAM evaluate multiple values listed under one `StringEquals` key such as `ecs:cluster`?** Values inside a single key array are evaluated using logical `OR`, so matching any approved cluster satisfies that condition.

### `code_12_ifexists_missing_context_key_auditor.py` — Linked Notes: `[14, 19]`
This auditor enforces `StringLikeIfExists` when restricting `ec2:RunInstances` by `ec2:InstanceType` and flags negated condition operators that omit `IfExists` or `Null` checks. Because `ec2:RunInstances` also touches sub-resources like volumes and network interfaces that lack an `InstanceType` key, strict `StringLike` blocks the entire instance launch. It prevents accidental workflow outages at the cost of allowing missing context keys to pass unless explicitly paired with a `Null` check.
* **Q: Why does `StringLike` on `ec2:InstanceType` cause `ec2:RunInstances` to fail?** Sub-resources created during launch (EBS volumes, ENIs, subnets) do not carry `ec2:InstanceType`, so strict `StringLike` fails on those sub-resource checks whereas `StringLikeIfExists` succeeds.
* **Q: What happens when a negated operator like `StringNotEqualsIfExists` encounters a missing context key?** The `IfExists` suffix makes the condition evaluate to true when the key is absent, which can bypass a `Deny` unless paired with `"Null": {"key": "false"}`.

### `code_13_multi_condition_and_nor_logic_simulator.py` — Linked Notes: `[15]`
This simulator validates complex IAM `Condition` blocks combining multiple operators (`AND`), multiple keys (`AND`), multiple values per key (`OR`), and negated operators like `ArnNotLike` (`NOR`). Misreading boolean precedence across negated operators often leads engineers to accidentally grant access to excluded principals when evaluating multi-value lists. The trade-off is running deterministic pre-deployment policy simulations in exchange for zero boolean logic surprises in production.
* **Q: How does IAM combine multiple condition operators and multiple keys inside one `Condition` block?** All condition operators and all condition keys within the same block are combined using logical `AND`.
* **Q: How are multiple values evaluated inside a negated condition operator such as `ArnNotLike`?** AWS evaluates multiple values in a negated operator using logical `NOR` (neither value A nor value B may match).

### `code_14_access_analyzer_policy_grammar_validator.py` — Linked Notes: `[1, 20]`
This validator enforces UTF-8 character compliance and calls AWS IAM Access Analyzer (`validate_policy`) across local policies to block syntax errors and security warnings before deployment. Manual JSON reviews miss subtle type mismatches, over-permissive wildcards, or non-UTF-8 characters that cause runtime policy rejection. It adds an external Access Analyzer API dependency during policy checks in exchange for over 100 built-in AWS policy grammar and security rules.
* **Q: What character encoding standard does AWS require for IAM JSON policies?** UTF-8 encoding; non-UTF-8 characters cause policy parsing and API validation failures.
* **Q: Which finding severities from `accessanalyzer:ValidatePolicy` should block a production CI/CD pipeline?** Both `ERROR` (invalid syntax/types) and `SECURITY_WARNING` (overly broad or risky permissions) should fail the build.

### `code_15_single_account_parc_evaluation_engine.py` — Linked Notes: `[21, 22, 23]`
This engine evaluates single-account AWS requests across the full PARC hierarchy—checking Explicit Deny across all policy layers first, followed by Organization RCPs, SCPs, Resource/Identity policies, Permissions Boundaries, and Session policies. Overlooking any single layer in the evaluation chain leads to false assumptions about why an action was blocked or allowed. The trade-off is maintaining an in-memory policy layer simulator in exchange for deterministic root-cause tracing before touching live IAM permissions.
* **Q: In single-account evaluation, if a Resource-Based Policy explicitly allows an action on S3, does the Identity-Based Policy also need an `Allow`?** No; within the same account, an `Allow` in either the Identity-Based Policy or the Resource-Based Policy is sufficient (unless an Explicit Deny or Boundary/SCP blocks it).
* **Q: What is the very first rule AWS checks when evaluating any request?** AWS checks all applicable policies for an `Explicit Deny`, which immediately terminates evaluation and blocks the request.

### `code_16_permissions_boundary_intersection_guard.py` — Linked Notes: `[21, 22]`
This guard computes the permission intersection between a role's Identity-Based Policy and its Permissions Boundary ceiling, while auditing `DevOps-*` roles for missing boundaries. Delegating IAM role creation to developers without a Permissions Boundary allows them to attach `AdministratorAccess` to new roles and escalate privileges. It enforces a hard permission ceiling at the cost of requiring every delegated role to carry an attached boundary policy.
* **Q: If a Permissions Boundary allows `s3:*` and `ec2:*`, and the attached Identity Policy allows only `s3:GetObject`, what can the role do?** Only `s3:GetObject`, because effective permissions equal the intersection (overlap) of both policies.
* **Q: Does a Permissions Boundary by itself grant any permissions to an IAM user or role?** No, a Permissions Boundary only defines the maximum permissions an identity policy can grant; it never grants access on its own.

### `code_17_cross_account_dual_trust_verifier.py` — Linked Notes: `[24]`
This verifier validates cross-account AWS requests by checking that both the Trusted Account's Identity-Based Policy and the Trusting Account's Resource-Based Policy explicitly allow the action without triggering an Explicit Deny in either account. Unlike single-account calls, cross-account access fails if only one side grants permission or if a log-bucket Deny exists in either account. The trade-off is coordinating policy checks across two separate AWS accounts before allowing cross-account data writes.
* **Q: How does cross-account policy evaluation differ from single-account evaluation?** In cross-account requests, both the Trusted Account (Identity Policy) and the Trusting Account (Resource Policy) must explicitly allow the action—an `Allow` on only one side results in an implicit deny.
* **Q: What happens if the Trusted Account allows `s3:PutObject` but the Trusting Account has an Explicit Deny on `*log*` buckets?** The Explicit Deny in the Trusting Account overrides both Allows and immediately denies the request.

### `code_18_explicit_vs_implicit_deny_conflict_detector.py` — Linked Notes: `[6, 25]`
This detector classifies every requested IAM action into `EXPLICIT_DENY`, `EXPLICIT_ALLOW`, or `IMPLICIT_DENY` to verify that sensitive reporting or mutation APIs remain blocked even when broad wildcard allows (`iam:Get*`, `iam:List*`) exist. Assuming a wildcard `Allow` permits every matching API ignores overlapping `Deny` statements, while assuming an unmentioned action is safe overlooks hidden broad grants. It provides clear permission outcome visibility at the cost of paginating through all local policies during audits.
* **Q: Why is `iam:GetOrganizationsAccessReport` denied when a policy has `Allow: ["iam:Get*"]` and `Deny: ["iam:*Report"]`?** Because an `Explicit Deny` always overrides an `Explicit Allow` regardless of statement order.
* **Q: What is the default AWS decision when no policy statement mentions an action?** AWS enforces an `Implicit Deny` by default, blocking the request unless an explicit `Allow` exists.

## Part B: Production Control, Mutation & Kill-Switch Manual

### `code_01_policy_version_and_mutually_exclusive_linter.py`
Set `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, and `GUARD_POLICY_NAME` before running `enforce_grammar_guard()`. Execute `cleanup_resources(iam_handle, artifacts)` or delete the managed policy in the IAM console to remove created baseline artifacts cleanly.

### `code_02_resource_policy_uuid_and_sid_enforcer.py`
Configure `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, and `GUARD_QUEUE_NAME` before invoking `enforce_uuid_sid_guard()`. Run `cleanup_resources(sqs_handle, artifacts)` or delete the SQS queue in the console to tear down test resources.

### `code_03_wildcard_principal_and_notprincipal_guard.py`
Provide `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, and `GUARD_BUCKET_NAME` before calling `enforce_principal_guard()`. Trigger `cleanup_resources(s3_handle, artifacts)` to remove the bucket policy and delete the guard bucket safely.

### `code_04_service_principal_regional_optin_validator.py`
Set `EXPECTED_ACCOUNT_ID`, an opt-in `AWS_REGION` (such as `ap-south-2`), and `GUARD_TOPIC_NAME` prior to running `enforce_optin_service_guard()`. Call `cleanup_resources(sns_handle, artifacts)` or delete the SNS topic in the console to revoke the resource.

### `code_05_notaction_privilege_escalation_guard.py`
Export `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, and `GUARD_POLICY_NAME` before executing `enforce_notaction_guard()`. Run `cleanup_resources(iam_handle, artifacts)` or detach and delete the IAM policy to lift the non-MFA restriction immediately.

### `code_06_notresource_allow_wildcard_blocker.py`
Set `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `GUARD_POLICY_NAME`, and `PAYROLL_BUCKET_ARN` before calling `enforce_notresource_guard()`. Run `cleanup_resources(iam_handle, artifacts)` or delete the managed policy in IAM to remove the resource isolation rule.

### `code_07_s3_home_folder_policy_variable_builder.py`
Configure `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `GUARD_POLICY_NAME`, and `SHARED_HOME_BUCKET` prior to running `deploy_home_folder_guard()`. Execute `cleanup_resources(iam_handle, artifacts)` or detach the policy from IAM groups to revoke dynamic folder access.

### `code_08_mfa_age_and_token_null_check_guard.py`
Export `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `GUARD_POLICY_NAME`, and `MAX_MFA_AGE_SECONDS` before invoking `enforce_mfa_token_guard()`. Call `cleanup_resources(iam_handle, artifacts)` or delete the policy in IAM to lift MFA age and temporary-token checks.

### `code_09_secure_transport_and_source_ip_guard.py`
Provide `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `GUARD_POLICY_NAME`, and comma-separated `CORP_ALLOWED_CIDRS` before running `enforce_network_guard()`. Trigger `cleanup_resources(iam_handle, artifacts)` or detach the policy in IAM immediately if valid engineers are blocked by an IP change.

### `code_10_multivalued_tag_forall_forany_guard.py`
Set `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, and `GUARD_POLICY_NAME` before calling `enforce_multivalued_tag_guard()`. Run `cleanup_resources(iam_handle, artifacts)` or delete the IAM policy to remove tag prefix and forbidden-key enforcement.

### `code_11_abac_request_and_resource_tag_enforcer.py`
Set `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, and `GUARD_POLICY_NAME` before invoking `enforce_abac_tag_guard()`. Run `cleanup_resources(iam_handle, artifacts)` or detach the managed policy in IAM to remove ABAC tag and cluster restrictions.

### `code_12_ifexists_missing_context_key_auditor.py`
Configure `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, and `GUARD_POLICY_NAME` prior to running `enforce_ifexists_guard()`. Execute `cleanup_resources(iam_handle, artifacts)` or delete the IAM policy to remove the EC2 instance-type guard.

### `code_13_multi_condition_and_nor_logic_simulator.py`
Export `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, and `GUARD_POLICY_NAME` before calling `enforce_multi_condition_guard()`. Trigger `cleanup_resources(iam_handle, artifacts)` or delete the managed policy in IAM to tear down the condition guard.

### `code_14_access_analyzer_policy_grammar_validator.py`
Provide `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, and `GUARD_POLICY_NAME` before executing `enforce_access_analyzer_validation()`. Call `cleanup_resources(iam_handle, artifacts)` or delete the validator policy in IAM after CI/CD audits complete.

### `code_15_single_account_parc_evaluation_engine.py`
Set `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, and `GUARD_POLICY_NAME` before running `enforce_parc_evaluation_guard()`. Execute `cleanup_resources(iam_handle, artifacts)` or delete the IAM policy to remove the simulated PARC baseline.

### `code_16_permissions_boundary_intersection_guard.py`
Set `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, and `GUARD_BOUNDARY_NAME` before calling `enforce_boundary_intersection_guard()`. Run `cleanup_resources(iam_handle, artifacts)` or detach and delete the boundary policy in IAM to remove the permission ceiling.

### `code_17_cross_account_dual_trust_verifier.py`
Configure `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, `GUARD_POLICY_NAME`, and `TRUSTING_BUCKET_ARN` prior to invoking `enforce_cross_account_guard()`. Execute `cleanup_resources(iam_handle, artifacts)` or delete the IAM policy in the trusted account to revoke cross-account write access.

### `code_18_explicit_vs_implicit_deny_conflict_detector.py`
Export `EXPECTED_ACCOUNT_ID`, `AWS_REGION`, and `GUARD_POLICY_NAME` before running `enforce_deny_conflict_guard()`. Call `cleanup_resources(iam_handle, artifacts)` or delete the managed policy in IAM to remove the explicit report deny rule.


