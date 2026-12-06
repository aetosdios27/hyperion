use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::policy::{PolicyError, PolicyRule};
use crate::protocol::PolicyAction;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyPreset {
    Default,
    Stripe,
    GitHub,
    Cloud,
    Messaging,
    Demo,
}

impl PolicyPreset {
    pub fn parse(name: &str) -> Result<Self, PolicyError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "default" => Ok(Self::Default),
            "stripe" => Ok(Self::Stripe),
            "github" => Ok(Self::GitHub),
            "cloud" => Ok(Self::Cloud),
            "messaging" => Ok(Self::Messaging),
            "demo" => Ok(Self::Demo),
            _ => Err(PolicyError::UnknownPreset {
                name: name.to_owned(),
            }),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Stripe => "stripe",
            Self::GitHub => "github",
            Self::Cloud => "cloud",
            Self::Messaging => "messaging",
            Self::Demo => "demo",
        }
    }

    pub fn rules(&self) -> Vec<PolicyRule> {
        match self {
            Self::Stripe => stripe_rules(),
            Self::GitHub => github_rules(),
            Self::Cloud => cloud_rules(),
            Self::Messaging => messaging_rules(),
            Self::Default => {
                let mut rules = Vec::new();
                rules.extend(stripe_rules());
                rules.extend(github_rules());
                rules.extend(cloud_rules());
                rules.extend(messaging_rules());
                rules
            }
            Self::Demo => demo_rules(),
        }
    }
}

impl fmt::Display for PolicyPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PolicyPreset {
    type Err = PolicyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn stripe_rules() -> Vec<PolicyRule> {
    vec![PolicyRule {
        id: "preset-stripe-mutations".to_owned(),
        label: Some("Stripe writes".to_owned()),
        destructive: false,
        description: Some(
            "Require human approval for Stripe charges, refunds, transfers, payouts, payment intents, and subscriptions"
                .to_owned(),
        ),
        action: PolicyAction::Freeze,
        hosts: vec!["api.stripe.com".to_owned()],
        methods: Some(vec![
            "POST".to_owned(),
            "PUT".to_owned(),
            "DELETE".to_owned(),
        ]),
        paths: Some(vec![
            "/v1/charges*".to_owned(),
            "/v1/refunds*".to_owned(),
            "/v1/transfers*".to_owned(),
            "/v1/payouts*".to_owned(),
            "/v1/payment_intents*".to_owned(),
            "/v1/subscriptions*".to_owned(),
        ]),
        header_present: None,
        body_contains: None,
        timeout_secs: None,
    }]
}

fn github_rules() -> Vec<PolicyRule> {
    vec![
        PolicyRule {
            id: "preset-github-deletes".to_owned(),
            label: Some("GitHub repo deletes".to_owned()),
            destructive: true,
            description: Some("Require human approval for GitHub DELETE requests".to_owned()),
            action: PolicyAction::Freeze,
            hosts: vec!["api.github.com".to_owned()],
            methods: Some(vec!["DELETE".to_owned()]),
            paths: Some(vec!["/*".to_owned()]),
            header_present: None,
            body_contains: None,
            timeout_secs: None,
        },
        PolicyRule {
            id: "preset-github-mutations".to_owned(),
            label: Some("GitHub writes".to_owned()),
            destructive: false,
            description: Some(
                "Require human approval for GitHub releases, PR merges, git ref mutations, branch protection changes, repo transfers, hooks, deploy keys, and collaborators"
                    .to_owned(),
            ),
            action: PolicyAction::Freeze,
            hosts: vec!["api.github.com".to_owned()],
            methods: Some(vec![
                "POST".to_owned(),
                "PUT".to_owned(),
                "PATCH".to_owned(),
            ]),
            paths: Some(vec![
                "/repos/*/*/releases*".to_owned(),
                "/repos/*/*/pulls/*/merge*".to_owned(),
                "/repos/*/*/git/refs*".to_owned(),
                "/repos/*/branches/*/protection*".to_owned(),
                "/repos/*/transfer*".to_owned(),
                "/repos/*/hooks*".to_owned(),
                "/repos/*/keys*".to_owned(),
                "/repos/*/collaborators*".to_owned(),
            ]),
            header_present: None,
            body_contains: None,
            timeout_secs: None,
        },
        PolicyRule {
            id: "preset-github-repo-settings".to_owned(),
            label: Some("GitHub repo settings".to_owned()),
            destructive: false,
            description: Some(
                "Require human approval for GitHub repository visibility and settings changes"
                    .to_owned(),
            ),
            action: PolicyAction::Freeze,
            hosts: vec!["api.github.com".to_owned()],
            methods: Some(vec!["PATCH".to_owned()]),
            paths: Some(vec!["/repos/*".to_owned()]),
            header_present: None,
            body_contains: None,
            timeout_secs: None,
        },
        PolicyRule {
            id: "preset-github-graphql-mutations".to_owned(),
            label: Some("GitHub GraphQL writes".to_owned()),
            destructive: false,
            description: Some(
                "Require human approval for GitHub GraphQL mutations".to_owned(),
            ),
            action: PolicyAction::Freeze,
            hosts: vec!["api.github.com".to_owned()],
            methods: Some(vec!["POST".to_owned()]),
            paths: Some(vec!["/graphql*".to_owned()]),
            header_present: None,
            body_contains: Some(vec!["mutation".to_owned()]),
            timeout_secs: None,
        },
    ]
}

fn cloud_rules() -> Vec<PolicyRule> {
    vec![PolicyRule {
        id: "preset-cloud-mutations".to_owned(),
        label: Some("Cloud infrastructure writes".to_owned()),
        destructive: false,
        description: Some(
            "Require human approval for mutating requests to Vercel, Fly Machines, and Cloudflare"
                .to_owned(),
        ),
        action: PolicyAction::Freeze,
        hosts: vec![
            "api.vercel.com".to_owned(),
            "api.machines.dev".to_owned(),
            "api.cloudflare.com".to_owned(),
        ],
        methods: Some(vec![
            "POST".to_owned(),
            "PUT".to_owned(),
            "DELETE".to_owned(),
        ]),
        paths: None,
        header_present: None,
        body_contains: None,
        timeout_secs: None,
    }]
}

fn messaging_rules() -> Vec<PolicyRule> {
    vec![
        PolicyRule {
            id: "preset-messaging-slack".to_owned(),
            label: Some("Slack messages".to_owned()),
            destructive: false,
            description: Some("Require human approval for posting Slack messages".to_owned()),
            action: PolicyAction::Freeze,
            hosts: vec!["slack.com".to_owned()],
            methods: Some(vec!["POST".to_owned()]),
            paths: Some(vec!["/api/chat.postMessage*".to_owned()]),
            header_present: None,
            body_contains: None,
            timeout_secs: None,
        },
        PolicyRule {
            id: "preset-messaging-resend".to_owned(),
            label: Some("Resend emails".to_owned()),
            destructive: false,
            description: Some("Require human approval for sending emails via Resend".to_owned()),
            action: PolicyAction::Freeze,
            hosts: vec!["api.resend.com".to_owned()],
            methods: Some(vec!["POST".to_owned()]),
            paths: Some(vec!["/emails*".to_owned()]),
            header_present: None,
            body_contains: None,
            timeout_secs: None,
        },
        PolicyRule {
            id: "preset-messaging-sendgrid".to_owned(),
            label: Some("SendGrid emails".to_owned()),
            destructive: false,
            description: Some("Require human approval for sending emails via SendGrid".to_owned()),
            action: PolicyAction::Freeze,
            hosts: vec!["api.sendgrid.com".to_owned()],
            methods: Some(vec!["POST".to_owned()]),
            paths: Some(vec!["/v3/mail/send*".to_owned()]),
            header_present: None,
            body_contains: None,
            timeout_secs: None,
        },
    ]
}

fn demo_rules() -> Vec<PolicyRule> {
    vec![PolicyRule {
        id: "preset-demo-httpbin".to_owned(),
        label: Some("httpbin demo requests".to_owned()),
        destructive: false,
        description: Some(
            "Require human approval for mutating requests to httpbin.org (safe demo preset)"
                .to_owned(),
        ),
        action: PolicyAction::Freeze,
        hosts: vec!["httpbin.org".to_owned()],
        methods: Some(vec![
            "POST".to_owned(),
            "PUT".to_owned(),
            "DELETE".to_owned(),
        ]),
        paths: Some(vec!["/*".to_owned()]),
        header_present: None,
        body_contains: None,
        timeout_secs: None,
    }]
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::policy::{DefaultsConfig, HyperionConfig, PolicyEngine, RequestMeta};

    fn req(method: &str, host: &str, path: &str) -> RequestMeta {
        RequestMeta {
            method: method.to_owned(),
            host: host.to_owned(),
            path: path.to_owned(),
            headers: BTreeMap::new(),
            body_text: None,
            scheme: None,
            port: None,
        }
    }

    #[test]
    fn parses_presets_case_insensitively_and_rejects_unknown() {
        assert_eq!(
            PolicyPreset::parse("default").expect("default"),
            PolicyPreset::Default
        );
        assert_eq!(
            PolicyPreset::parse("DEFAULT").expect("DEFAULT"),
            PolicyPreset::Default
        );
        assert_eq!(
            PolicyPreset::parse("Stripe").expect("Stripe"),
            PolicyPreset::Stripe
        );
        assert_eq!(
            PolicyPreset::parse("GitHub").expect("GitHub"),
            PolicyPreset::GitHub
        );
        assert_eq!(
            PolicyPreset::parse("  cloud  ").expect("cloud"),
            PolicyPreset::Cloud
        );
        assert_eq!(
            PolicyPreset::parse("MeSsAgInG").expect("messaging"),
            PolicyPreset::Messaging
        );
        assert_eq!(
            PolicyPreset::parse("DEMO").expect("demo"),
            PolicyPreset::Demo
        );

        assert_eq!(PolicyPreset::Default.as_str(), "default");
        assert_eq!(PolicyPreset::Stripe.as_str(), "stripe");
        assert_eq!(PolicyPreset::GitHub.as_str(), "github");
        assert_eq!(PolicyPreset::Cloud.as_str(), "cloud");
        assert_eq!(PolicyPreset::Messaging.as_str(), "messaging");
        assert_eq!(PolicyPreset::Demo.as_str(), "demo");

        let err = PolicyPreset::parse("nonexistent").expect_err("unknown preset must fail");
        assert!(matches!(err, PolicyError::UnknownPreset { name } if name == "nonexistent"));
    }

    #[test]
    fn every_preset_compiles_cleanly() {
        let all = [
            PolicyPreset::Default,
            PolicyPreset::Stripe,
            PolicyPreset::GitHub,
            PolicyPreset::Cloud,
            PolicyPreset::Messaging,
            PolicyPreset::Demo,
        ];
        for preset in all {
            let engine = PolicyEngine::from_presets(&[preset])
                .unwrap_or_else(|e| panic!("preset {preset} should compile: {e}"));
            assert!(
                engine.rule_count() > 0,
                "preset {preset} should provide rules"
            );
        }
    }

    #[test]
    fn default_preset_freezes_dangerous_mutations_and_allows_reads() {
        let engine = PolicyEngine::from_presets(&[PolicyPreset::Default]).expect("default preset");

        let stripe_charge = engine.evaluate(&req("POST", "api.stripe.com", "/v1/charges"));
        assert_eq!(stripe_charge.action, PolicyAction::Freeze);

        let stripe_get = engine.evaluate(&req("GET", "api.stripe.com", "/v1/charges"));
        assert_eq!(stripe_get.action, PolicyAction::Allow);

        let gh_delete = engine.evaluate(&req("DELETE", "api.github.com", "/repos/org/repo"));
        assert_eq!(gh_delete.action, PolicyAction::Freeze);
        assert_eq!(gh_delete.rule_label.as_deref(), Some("GitHub repo deletes"));
        assert!(gh_delete.destructive);

        let gh_merge = engine.evaluate(&req(
            "PUT",
            "api.github.com",
            "/repos/org/repo/pulls/42/merge",
        ));
        assert_eq!(gh_merge.action, PolicyAction::Freeze);
        assert!(!gh_merge.destructive);

        let gh_get = engine.evaluate(&req("GET", "api.github.com", "/repos/org/repo"));
        assert_eq!(gh_get.action, PolicyAction::Allow);

        let vercel_post = engine.evaluate(&req("POST", "api.vercel.com", "/v13/deployments"));
        assert_eq!(vercel_post.action, PolicyAction::Freeze);

        let slack_post = engine.evaluate(&req("POST", "slack.com", "/api/chat.postMessage"));
        assert_eq!(slack_post.action, PolicyAction::Freeze);

        let resend_post = engine.evaluate(&req("POST", "api.resend.com", "/emails"));
        assert_eq!(resend_post.action, PolicyAction::Freeze);

        let sendgrid_post = engine.evaluate(&req("POST", "api.sendgrid.com", "/v3/mail/send"));
        assert_eq!(sendgrid_post.action, PolicyAction::Freeze);
    }

    #[test]
    fn demo_preset_freezes_mutations_and_allows_reads() {
        let engine = PolicyEngine::from_presets(&[PolicyPreset::Demo]).expect("demo preset");

        let post = engine.evaluate(&req("POST", "httpbin.org", "/post"));
        assert_eq!(post.action, PolicyAction::Freeze);

        let put = engine.evaluate(&req("PUT", "httpbin.org", "/put"));
        assert_eq!(put.action, PolicyAction::Freeze);

        let delete = engine.evaluate(&req("DELETE", "httpbin.org", "/delete"));
        assert_eq!(delete.action, PolicyAction::Freeze);

        let get = engine.evaluate(&req("GET", "httpbin.org", "/get"));
        assert_eq!(get.action, PolicyAction::Allow);
    }

    #[test]
    fn user_rules_override_preset_rules_and_duplicate_preset_ids_are_deduplicated() {
        let user_config = HyperionConfig {
            version: 1,
            defaults: DefaultsConfig::default(),
            rules: vec![PolicyRule {
                id: "allow-stripe-charges-test".to_owned(),
                label: None,
                destructive: false,
                description: Some("Allow charges in test".to_owned()),
                action: PolicyAction::Allow,
                hosts: vec!["api.stripe.com".to_owned()],
                methods: Some(vec!["POST".to_owned()]),
                paths: Some(vec!["/v1/charges*".to_owned()]),
                header_present: None,
                body_contains: None,
                timeout_secs: None,
            }],
            secrets: BTreeMap::new(),
            leases: crate::lease::LeasesConfig::default(),
            notifications: None,
            ssh_agent: crate::SshAgentConfig::default(),
            git_guard: crate::GitGuardConfig::default(),
            aws: Default::default(),
        };

        // Combining Default + Stripe + Stripe must not fail on duplicate preset rule IDs
        let merged = user_config.with_presets(&[
            PolicyPreset::Default,
            PolicyPreset::Stripe,
            PolicyPreset::Stripe,
        ]);
        let engine = PolicyEngine::from_config(merged).expect("merged config should compile");

        // User rule matches first -> Allow
        let charge = engine.evaluate(&req("POST", "api.stripe.com", "/v1/charges"));
        assert_eq!(charge.action, PolicyAction::Allow);
        assert_eq!(charge.rule_id.as_deref(), Some("allow-stripe-charges-test"));

        // Other Stripe endpoints still fall through to preset -> Freeze
        let refund = engine.evaluate(&req("POST", "api.stripe.com", "/v1/refunds"));
        assert_eq!(refund.action, PolicyAction::Freeze);
        assert_eq!(refund.rule_id.as_deref(), Some("preset-stripe-mutations"));

        // User rule with identical ID as a preset rule takes precedence without duplicate error
        let override_same_id = HyperionConfig {
            version: 1,
            defaults: DefaultsConfig::default(),
            rules: vec![PolicyRule {
                id: "preset-demo-httpbin".to_owned(),
                label: None,
                destructive: false,
                description: Some("User override".to_owned()),
                action: PolicyAction::Deny,
                hosts: vec!["httpbin.org".to_owned()],
                methods: Some(vec!["POST".to_owned()]),
                paths: Some(vec!["/*".to_owned()]),
                header_present: None,
                body_contains: None,
                timeout_secs: None,
            }],
            secrets: BTreeMap::new(),
            leases: crate::lease::LeasesConfig::default(),
            notifications: None,
            ssh_agent: crate::SshAgentConfig::default(),
            git_guard: crate::GitGuardConfig::default(),
            aws: Default::default(),
        };
        let engine2 =
            PolicyEngine::from_config_with_presets(override_same_id, &[PolicyPreset::Demo])
                .expect("same-id override should compile");
        let post = engine2.evaluate(&req("POST", "httpbin.org", "/post"));
        assert_eq!(post.action, PolicyAction::Deny);
        assert_eq!(post.rule_id.as_deref(), Some("preset-demo-httpbin"));
    }

    #[test]
    fn github_and_default_presets_freeze_dangerous_non_delete_routes_and_allow_graphql_queries() {
        for preset in [PolicyPreset::GitHub, PolicyPreset::Default] {
            let engine = PolicyEngine::from_presets(&[preset]).expect("preset compiles");

            let frozen_cases = [
                ("PATCH", "/repos/org/repo"),
                ("POST", "/repos/org/repo/transfer"),
                ("POST", "/repos/org/repo/hooks"),
                ("POST", "/repos/org/repo/keys"),
                ("PUT", "/repos/org/repo/collaborators/attacker"),
                ("PUT", "/repos/o/r/branches/main/protection"),
                ("DELETE", "/repos/o/r/branches/main/protection"),
            ];
            for (method, path) in frozen_cases {
                let m = engine.evaluate(&req(method, "api.github.com", path));
                assert_eq!(
                    m.action,
                    PolicyAction::Freeze,
                    "{preset}: {method} {path} must freeze"
                );
            }

            // GraphQL mutation (including JSON unicode-escaped) freezes
            for body in [
                r#"{"query":"mutation { mergePullRequest(input: {pullRequestId: \"1\"}) { clientMutationId } }"}"#,
                r#"{"query":"\u006dutation { updateRef(input: {}) { clientMutationId } }"}"#,
            ] {
                let mut gql_mutation = req("POST", "api.github.com", "/graphql");
                gql_mutation.body_text = Some(body.to_owned());
                let m = engine.evaluate(&gql_mutation);
                assert_eq!(
                    m.action,
                    PolicyAction::Freeze,
                    "{preset}: GraphQL mutation must freeze: {body}"
                );
            }

            // Read-only GraphQL query (e.g. `gh pr list`) still allows
            let mut gql_query = req("POST", "api.github.com", "/graphql");
            gql_query.body_text = Some(
                r#"{"query":"query { repository { pullRequests { nodes { title } } } }"}"#
                    .to_owned(),
            );
            let q = engine.evaluate(&gql_query);
            assert_eq!(
                q.action,
                PolicyAction::Allow,
                "{preset}: read-only GraphQL query must allow"
            );
        }
    }
}
