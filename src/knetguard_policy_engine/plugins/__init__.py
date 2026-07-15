# KNetGuard Compliance Plugins
from knetguard_policy_engine.plugins.base import BasePolicyPlugin
from knetguard_policy_engine.plugins.auth0_rules import Auth0RulesPolicyPlugin
from knetguard_policy_engine.plugins.aws_iam import AwsIamPolicyPlugin
from knetguard_policy_engine.plugins.azure_rbac import AzureRbacPolicyPlugin
from knetguard_policy_engine.plugins.cloudflare_waf import CloudflareWafPolicyPlugin
from knetguard_policy_engine.plugins.datadog_alerts import DatadogAlertsPolicyPlugin
from knetguard_policy_engine.plugins.docker_security import DockerSecurityPolicyPlugin
from knetguard_policy_engine.plugins.gcp_iam import GcpIamPolicyPlugin
from knetguard_policy_engine.plugins.github_actions import GithubActionsPolicyPlugin
from knetguard_policy_engine.plugins.hashicorp_nomad import NomadJobPolicyPlugin
from knetguard_policy_engine.plugins.istio_authorization import IstioAuthorizationPolicyPlugin
from knetguard_policy_engine.plugins.jenkins_pipelines import JenkinsPipelinesPolicyPlugin
from knetguard_policy_engine.plugins.k8s_rbac import K8sRbacPolicyPlugin
from knetguard_policy_engine.plugins.keycloak_client import KeycloakClientPolicyPlugin
from knetguard_policy_engine.plugins.mysql_grants import MySqlGrantsPolicyPlugin
from knetguard_policy_engine.plugins.nginx_ingress import NginxIngressPolicyPlugin
from knetguard_policy_engine.plugins.okta_auth import OktaAuthPolicyPlugin
from knetguard_policy_engine.plugins.postgres_db import PostgresDbPolicyPlugin
from knetguard_policy_engine.plugins.redis_acls import RedisAclsPolicyPlugin
from knetguard_policy_engine.plugins.slack_notify import SlackNotifyPolicyPlugin
from knetguard_policy_engine.plugins.vault_secrets import VaultSecretsPolicyPlugin
from knetguard_policy_engine.plugins.snowflake_policies import SnowflakePoliciesPlugin
from knetguard_policy_engine.plugins.aws_kms_rotation import AwsKmsRotationPlugin
from knetguard_policy_engine.plugins.terraform_security import TerraformSecurityPlugin

PLUGINS_MAP = {
    "auth0_rules": Auth0RulesPolicyPlugin(),
    "aws_iam": AwsIamPolicyPlugin(),
    "azure_rbac": AzureRbacPolicyPlugin(),
    "cloudflare_waf": CloudflareWafPolicyPlugin(),
    "datadog_alerts": DatadogAlertsPolicyPlugin(),
    "docker_security": DockerSecurityPolicyPlugin(),
    "gcp_iam": GcpIamPolicyPlugin(),
    "github_actions": GithubActionsPolicyPlugin(),
    "hashicorp_nomad": NomadJobPolicyPlugin(),
    "istio_authorization": IstioAuthorizationPolicyPlugin(),
    "jenkins_pipelines": JenkinsPipelinesPolicyPlugin(),
    "k8s_rbac": K8sRbacPolicyPlugin(),
    "keycloak_client": KeycloakClientPolicyPlugin(),
    "mysql_grants": MySqlGrantsPolicyPlugin(),
    "nginx_ingress": NginxIngressPolicyPlugin(),
    "okta_auth": OktaAuthPolicyPlugin(),
    "postgres_db": PostgresDbPolicyPlugin(),
    "redis_acls": RedisAclsPolicyPlugin(),
    "slack_notify": SlackNotifyPolicyPlugin(),
    "vault_secrets": VaultSecretsPolicyPlugin(),
    "snowflake_policies": SnowflakePoliciesPlugin(),
    "aws_kms_rotation": AwsKmsRotationPlugin(),
    "terraform_security": TerraformSecurityPlugin()
}
