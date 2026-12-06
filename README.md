# Pillar-01: Identity, Access Management & Multi-Account Governance

Production-grade, single-responsibility AWS & Multi-Cloud security guardrails, least-privilege IAM enforcement, Trusted Identity Propagation (TIP), and automated kill-switch architectures.

## Repository Navigation & Subjects

* **[Master Search Index (`MASTER_INDEX.md`)](./MASTER_INDEX.md)** — Clickable 1-second keyword index across all scripts in Pillar-01.
* **[Subject-01: IAM Identity Center — Empowering Secure Access to Generative AI Applications](./Subject-01-IAM-Identity-Center-Empowering-Secure-Access-to-GenAI/README.md)** — 21 single-responsibility Python guards (`code_01` to `code_21`) covering Account vs. Organization IDC instances, SCIM v2 & SAML 2.0 federation, Amazon Q Developer IDE sessions, Amazon Q Business Web Experience, OIDC Trusted Token Issuers, Customer Managed OAuth 2.0 apps, STS `CreateTokenWithIAM` + `AssumeRole` (`ProvidedContexts`) token exchange, 60s pre-expiry refresh timers, and reverse-order teardown.

* **[Subject-02: Refining IAM Permissions Like A Pro](./Subject-02-Refining-IAM-Permissions-Like-A-Pro/README.md)** — 18 single-responsibility Python guards (`code_01` to `code_18`) with Linked PDF Note serial traceability, Access Analyzer validation, GitHub/S3 CodeConnections CI/CD gate, and reverse-order teardown.

* **[Subject-03: IAM JSON Policy Element Reference](./Subject-03-IAM-JSON-Policy-Element-Reference/README.md)** — 18 single-responsibility Python guards (`code_01` to `code_18`) with Linked PDF Note serial traceability covering JSON policy syntax, `Principal`/`NotPrincipal`, `Action`/`NotAction`, `Resource`/`NotResource`, `Condition` operators, policy variables, PARC evaluation logic, and cross-account dual-trust checks.

* **[Subject-04: Delegate Access Across AWS Accounts Using IAM Roles](./Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles/README.md)** — 22 single-responsibility Python guards (`code_01` to `code_22`) with Linked PDF Note serial traceability covering cross-account `AssumeRole`, `ExternalId`, MFA enforcement, `AssumeRoot`, ABAC tags, SAML 2.0 & GitHub OIDC, outbound & cross-partition JWT federation, `SourceIdentity`, transitive tags, data perimeters, FAS, and Access Analyzer Zelkova gates.

* **[Subject-05: AWS Organizations User Guide](./Subject-05-AWS-Organizations-User-Guide/README.md)** — 20 single-responsibility Python guards (`code_01` to `code_20`) with Linked PDF Note serial traceability covering All-Features root locks, Centralized Root Access, Workload OUs, SCPs, RCPs, Delegated Admin Resource Policies, Declarative EC2/S3/Backup/Tag/Chatbot/AI Opt-Out/Security Hub CSPM/GuardDuty/Inspector/Bedrock/Upgrade Rollout policies, and `us-east-1` EventBridge watchdogs.

* **[Subject-06: AWS Control Tower User Guide](./Subject-06-AWS-Control-Tower-User-Guide/README.md)** — 22 single-responsibility Python guards (`code_01` to `code_22`) with Linked PDF Note serial traceability covering Landing Zone v4.0 schemas, `/service-role/` trust conditions, KMS CMK policies, `150,000` capacity formulas, Mixed Governance & Region Deny, CfCT v2 (`alfred`), AFC Hub Blueprints, AFT pipelines, EventBridge Drift remediation, L5 Nested OUs, split logging buckets, and safe decommissioning.

* **[Subject-07: Least Privilege with IAM Access Analyzer (AWS Workshop)](./Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop/README.md)** — 22 single-responsibility Python guards (`code_01` to `code_22`) with Linked PDF Note serial traceability covering Data Perimeters (Trusted Identities RCP, Trusted Resources SCP, Expected Networks SCP, VPC Endpoints, Lambda VPC Config), ExternalId trusts, `ValidatePolicy`, Custom Policy Checks (`NoPublicAccess`, `DeniedActions`, `NoNewAccess`), CloudTrail policy generation, SQS remediation, EventBridge/SNS alerts, automated `CreatePolicyVersion` Lambda reviews, Permissions Boundaries, KMS key policies, and S3 prefix/ABAC tag conditions.

* **[Subject-08: AWS IAM Access Analyzer & Policy Evaluation Logic](./Subject-08-IAM-Access-Analyzer-and-Policy-Evaluation/README.md)** — 18 single-responsibility Python guards (`code_01` to `code_18`) with Linked PDF Note serial traceability covering Request Context PARC simulation, Same-Account Union vs. Cross-Account Dual-Approval, Explicit vs. Implicit Deny precedence, Access Troubleshooter SCP leak protection, External/Internal/Unused Access Analyzers, Delegated Admin, Archive Rules, Error Findings remediation, EventBridge routing, Security Hub CSPM ASFF sync, CloudTrail API auditing, `ValidatePolicy`, Custom Policy Checks, Centralized Root SCPs, and SAML 2.0 federation hardening.

## Security & Architecture Standards
* **Strict Account Lock:** Every script verifies `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` prior to execution.
* **Least-Privilege Embedded Policy:** Each script declares its exact minimum IAM action set (`LEAST_PRIVILEGE_POLICY`).
* **Deterministic Rollback:** Every guard includes a built-in `cleanup_resources()` kill-switch (`AUTO_CLEANUP=true`).
