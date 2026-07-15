# 20 Performable SWE-bench Developer Tasks in KNetGuard Network Policy Engine

This document contains 20 distinct coding, debugging, and baseline auditing tasks that can be performed in this repository. These tasks represent typical SWE-bench / Silver challenges spanning core engines, CLI features, and network policy path validations.

---

### Core & CLI Tasks

#### Task 1: MRO Custom Tie-Breaker Logic
- **Module**: `src/knetguard_policy_engine/core/linearizer.py`
- **Description**: Extend the C3 Method Resolution Order baseline compiler to support custom tie-breakers when multiple sibling policy configurations are defined at the same level.
- **Goal**: Implement fallback lexicographical order by baseline ID when MRO merge faces ambiguous merge paths.
- **Verification**: `tests/test_linearizer.py`

#### Task 2: LRU Caching for Template AST Nodes
- **Module**: `src/knetguard_policy_engine/core/template.py`
- **Description**: The template engine parses expressions repeatedly on every request. Add a fast LRU cache to save and retrieve parsed Abstract Syntax Tree (AST) node sequences for duplicate expressions.
- **Goal**: Prevent reparsing strings, boosting performance by 40% under high-frequency reconciliation workloads.
- **Verification**: `tests/test_template.py`

#### Task 3: CLI Compliance Audit Subcommand
- **Module**: `src/knetguard_policy_engine/cli.py`
- **Description**: Add a new CLI command `audit --plugin <name> --file <config_json>` to trigger direct compliance verification of files outside the main baseline graph sequence.
- **Goal**: Output compliant/non-compliant status and remediation guidelines to stdout in JSON format.
- **Verification**: `tests/test_cli.py`

#### Task 4: Visualizer Export to Cytoscape.js Format
- **Module**: `src/knetguard_policy_engine/core/visualizer.py`
- **Description**: The existing visualizer prints graph structure to console text format. Implement a Cytoscape JSON output format (`--format cytoscape`).
- **Goal**: Generate elements array containing nodes and edges mapped correctly for UI rendering libraries.
- **Verification**: `tests/test_visualizer.py`

#### Task 5: Template Loop Scope Parent Context Access
- **Module**: `src/knetguard_policy_engine/core/template.py`
- **Description**: In nested loops, inner loops shadow outer variables. Implement `loop.parent` to access the parent loop context scope values (e.g. `loop.parent.index`).
- **Goal**: Expose inner variables shadowing prevention rules.
- **Verification**: `tests/test_template.py`

#### Task 6: Network Simulator - Egress Pod Isolation Check
- **Module**: `src/knetguard_policy_engine/core/network_simulator.py`
- **Description**: Implement a check to verify if a pod matches a DefaultDeny egress policy, blocking all egress traffic unless explicitly allowed.
- **Goal**: Return False for egress requests when DefaultDeny is applied on the namespace.
- **Verification**: `tests/test_network_simulator.py`

#### Task 7: Port Auditor - Support Port Ranges
- **Module**: `src/knetguard_policy_engine/core/port_auditor.py`
- **Description**: Extend port auditor to support port ranges formatted as strings (e.g., `80-90` or `1000-2000`).
- **Goal**: Parse ranges and verify if the target port falls within the bounds.
- **Verification**: `tests/test_port_auditor.py`

---

### Cloud Compliance Plugins

#### Task 8: AWS IAM - Enforce MFA for Administrative Actions
- **Module**: `src/knetguard_policy_engine/plugins/aws_iam.py`
- **Description**: Add an audit check to flag actions like `iam:CreateAccessKey` or `iam:AttachUserPolicy` when no Condition block checking `aws:MultiFactorAuthPresent == true` is defined.
- **Goal**: Return severity level `high` and risk score increase when admin rights bypass MFA.
- **Verification**: `tests/test_plugin_aws_iam.py`

#### Task 9: GCP IAM - Enforce Service Account Key Expiry
- **Module**: `src/knetguard_policy_engine/plugins/gcp_iam.py`
- **Description**: Implement a validation rule checking Custom Roles and Service Account parameters to ensure key expiration periods do not exceed corporate policy limit (90 days).
- **Goal**: Verify `gcp_key_rotation_days` inside context rules and flag violations.
- **Verification**: `tests/test_plugin_gcp_iam.py`

#### Task 10: Azure RBAC - subscription-level wildcard assignments
- **Module**: `src/knetguard_policy_engine/plugins/azure_rbac.py`
- **Description**: Write a compliance rule to block roles allowing `*` or `Microsoft.Compute/*` when the role assignable scope is set to `/` or subscription root.
- **Goal**: Escalate findings to `critical` and risk score to `90.0` if subscription-level wildcard access is found.
- **Verification**: `tests/test_plugin_azure_rbac.py`

#### Task 11: Kubernetes RBAC - Privileged HostPath Volume Mounts
- **Module**: `src/knetguard_policy_engine/plugins/k8s_rbac.py`
- **Description**: Expand K8s rules validator to audit binding roles that allow write access to `pods/exec` or volumes mounting the host filesystem (`hostPath`).
- **Goal**: Identify container escape risk vectors and suggest PodSecurityStandard constraints.
- **Verification**: `tests/test_plugin_k8s_rbac.py`

#### Task 12: GitHub Actions - Dangerous pull_request_target Triggers
- **Module**: `src/knetguard_policy_engine/plugins/github_actions.py`
- **Description**: Audit workflow files containing execution steps that run on `pull_request_target` triggers and check-out untrusted external forks code.
- **Goal**: Audit for occurrences of `actions/checkout` without strict ref pins and label them `critical`.
- **Verification**: `tests/test_plugin_github_actions.py`

#### Task 13: Nginx Ingress - Reject Weak TLS Protocols
- **Module**: `src/knetguard_policy_engine/plugins/nginx_ingress.py`
- **Description**: Check server annotation properties in Ingress configs to block TLSv1.0 and TLSv1.1 protocols.
- **Goal**: Raise high severity alert if `ssl-protocols` lists values below TLSv1.2.
- **Verification**: `tests/test_plugin_nginx_ingress.py`

#### Task 14: Okta Auth - Password Length Policy Enforcement
- **Module**: `src/knetguard_policy_engine/plugins/okta_auth.py`
- **Description**: Validate password policy settings to enforce a minimum length of 14 characters.
- **Goal**: Flag configurations defining length below 14 as non-compliant.
- **Verification**: `tests/test_plugin_okta_auth.py`

#### Task 15: PostgreSQL DB - Revoke Public Schema Permissions
- **Module**: `src/knetguard_policy_engine/plugins/postgres_db.py`
- **Description**: Verify database user privilege structures to ensure that default CREATE privileges on the `public` schema are revoked for standard users.
- **Goal**: Flag default schema privileges to prevent database-wide namespace collision risks.
- **Verification**: `tests/test_plugin_postgres_db.py`

#### Task 16: Slack Notify - Sensitive Alert Routing to Public Channels
- **Module**: `src/knetguard_policy_engine/plugins/slack_notify.py`
- **Description**: Add a check in Slack notify plugin to scan channel bindings and verify that critical security/secret-related alert scopes are not bound to general public channels.
- **Goal**: Enforce sensitive notifications to be sent to private `#security-*` channels.
- **Verification**: `tests/test_plugin_slack_notify.py`

#### Task 17: HashiCorp Vault - Enforce Token Max TTL Limits
- **Module**: `src/knetguard_policy_engine/plugins/vault_secrets.py`
- **Description**: Scan Vault role definitions and policies to verify that default client token Max TTL periods do not exceed 24 hours (86400 seconds).
- **Goal**: Flag token leases violating the limits and raise medium severity alerts.
- **Verification**: `tests/test_plugin_vault_secrets.py`

#### Task 18: Cloudflare WAF - Enforce Authenticated Origin Pulls
- **Module**: `src/knetguard_policy_engine/plugins/cloudflare_waf.py`
- **Description**: Verify zone security settings to ensure Authenticated Origin Pulls certificate integration is enabled.
- **Goal**: Block bypassing Cloudflare WAF via direct IP access to origin.
- **Verification**: `tests/test_plugin_cloudflare_waf.py`

#### Task 19: Docker Security - Flag Privileged Mode and Sockets Mounts
- **Module**: `src/knetguard_policy_engine/plugins/docker_security.py`
- **Description**: Detect and block Docker Compose services configured with `privileged: true` or mounting `/var/run/docker.sock` to prevent host takeover.
- **Goal**: Return non-compliance and critical severity levels for either violation.
- **Verification**: `tests/test_plugin_docker_security.py`

#### Task 20: Snowflake Policies - Dynamic Data Masking tag check
- **Module**: `src/knetguard_policy_engine/plugins/snowflake_policies.py`
- **Description**: Scan Snowflake table definitions to verify columns with tags like `SSN` or `PII` have active masking policies.
- **Goal**: Flag columns missing masking policies.
- **Verification**: `tests/test_plugin_snowflake_policies.py`
