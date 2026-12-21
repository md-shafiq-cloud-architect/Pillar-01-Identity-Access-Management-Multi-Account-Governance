![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Pillar 01 Identity Access Management Multi Account Governance

Production-grade, single-responsibility AWS & Multi-Cloud security guardrails, least-privilege IAM enforcement, and automated verification architectures.

## 🔗 Repository Navigation & Subjects

* **Master Search Index ([`MASTER_INDEX.md`](MASTER_INDEX.md))** — Clickable keyword index across all scripts in this repository.

* **[Subject 01 IAM Identity Center Empowering Secure Access to GenAI](./Subject-01-IAM-Identity-Center-Empowering-Secure-Access-to-GenAI/)** — **21** single-responsibility Python guards (`code_01_idc_account_instance_bootstrap` to `code_21_master_genai_idc_teardown`).

* **[Subject 02 Refining IAM Permissions Like A Pro](./Subject-02-Refining-IAM-Permissions-Like-A-Pro/)** — **18** single-responsibility Python guards (`code_01_external_access_analyzer_guard` to `code_18_sandbox_master_teardown_guard`).

* **[Subject 03 IAM JSON Policy Element Reference](./Subject-03-IAM-JSON-Policy-Element-Reference/)** — **18** single-responsibility Python guards (`code_01_policy_version_and_mutually_exclusive_linter` to `code_18_explicit_vs_implicit_deny_conflict_detector`).

* **[Subject 04 Delegate Access Across AWS Accounts Using IAM Roles](./Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles/)** — **22** single-responsibility Python guards (`code_01_cross_account_s3_role_delegation` to `code_22_unused_credentials_rotator_reaper`).

* **[Subject 05 AWS Organizations User Guide](./Subject-05-AWS-Organizations-User-Guide/)** — **20** single-responsibility Python guards (`code_01_org_all_features_root_guard` to `code_20_org_lifecycle_state_eventbridge_watchdog`).

* **[Subject 06 AWS Control Tower User Guide](./Subject-06-AWS-Control-Tower-User-Guide/)** — **22** single-responsibility Python guards (`code_01_ct_prelaunch_validator` to `code_22_decommission_precheck_orphan_scanner`).

* **[Subject 07 Least Privilege with IAM Access Analyzer AWS Workshop](./Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop/)** — **22** single-responsibility Python guards (`code_01_data_perimeter_trusted_identities_rcp` to `code_22_s3_mandatory_cost_center_null_guard`).

* **[Subject 08 IAM Access Analyzer and Policy Evaluation](./Subject-08-IAM-Access-Analyzer-and-Policy-Evaluation/)** — **18** single-responsibility Python guards (`code_01_request_context_parc_evaluator` to `code_18_saml_federation_provider_hardener`).
