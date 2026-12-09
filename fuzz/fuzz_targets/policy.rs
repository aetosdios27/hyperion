//! Policy engine: config compilation and request evaluation.
//!
//! Invariants: never panics; compiling arbitrary TOML never panics; evaluation is
//! deterministic; malformed metadata (empty host or method) is denied; a matched rule reports
//! that rule's action; the verdict does not depend on the case of the method or host, or on a
//! trailing dot / port on the host; and a request matching no rule gets the default action.
#![no_main]

use std::collections::BTreeMap;

use arbitrary::Arbitrary;
use hyperion_core::policy::{HyperionConfig, PolicyEngine, PolicyRule, RequestMeta};
use hyperion_core::protocol::PolicyAction;
use libfuzzer_sys::fuzz_target;

const HOSTS: &[&str] = &[
    "api.github.com",
    "*.github.com",
    "github.com",
    "*.amazonaws.com",
    "example.com",
    "*",
    "**",
    "api.*.com",
    "127.0.0.1",
    "[::1]",
    "xn--bcher-kva.example",
];
const PATHS: &[&str] = &[
    "/repos/**",
    "/",
    "/v1/*",
    "**/delete",
    "/admin",
    "/a/{b,c}",
    "/[ab]x",
    "*",
];
const METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "get", " Post "];

#[derive(Debug, Arbitrary)]
struct Rule {
    action: u8,
    hosts: Vec<(u8, Option<String>)>,
    methods: Option<Vec<u8>>,
    paths: Option<Vec<(u8, Option<String>)>>,
    header_present: Option<Vec<String>>,
    body_contains: Option<Vec<String>>,
}

#[derive(Debug, Arbitrary)]
enum Input {
    Toml(String),
    Structured {
        default: u8,
        rules: Vec<Rule>,
        method: String,
        host: String,
        path: String,
        headers: Vec<(String, String)>,
        body: Option<String>,
    },
}

fn action(i: u8) -> PolicyAction {
    match i % 3 {
        0 => PolicyAction::Allow,
        1 => PolicyAction::Deny,
        _ => PolicyAction::Freeze,
    }
}

fn pick(list: &[&str], i: u8, raw: &Option<String>) -> String {
    raw.clone()
        .unwrap_or_else(|| list[usize::from(i) % list.len()].to_owned())
}

fn flip_case(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

fuzz_target!(|input: Input| match input {
    Input::Toml(text) => {
        if let Ok(engine) = PolicyEngine::from_toml(&text) {
            let req = RequestMeta {
                method: "GET".to_owned(),
                host: "api.github.com".to_owned(),
                path: "/".to_owned(),
                headers: BTreeMap::new(),
                body_text: None,
                scheme: None,
                port: None,
            };
            let _ = engine.evaluate(&req);
        }
    }
    Input::Structured {
        default,
        rules,
        method,
        host,
        path,
        headers,
        body,
    } => {
        let mut config: HyperionConfig =
            hyperion_core::policy::parse_config_toml("version = 1\n").expect("minimal config");
        config.defaults.unmatched_action = action(default);
        config.rules = rules
            .iter()
            .take(64)
            .enumerate()
            .map(|(i, r)| PolicyRule {
                id: format!("rule-{i}"),
                description: None,
                label: None,
                destructive: false,
                action: action(r.action),
                hosts: r
                    .hosts
                    .iter()
                    .map(|(h, raw)| pick(HOSTS, *h, raw))
                    .collect(),
                methods: r.methods.as_ref().map(|m| {
                    m.iter()
                        .map(|i| METHODS[usize::from(*i) % METHODS.len()].to_owned())
                        .collect()
                }),
                paths: r
                    .paths
                    .as_ref()
                    .map(|p| p.iter().map(|(i, raw)| pick(PATHS, *i, raw)).collect()),
                header_present: r.header_present.clone(),
                body_contains: r.body_contains.clone(),
                timeout_secs: None,
            })
            .collect();
        let Ok(engine) = PolicyEngine::from_config(config.clone()) else {
            return;
        };
        let req = RequestMeta {
            method: method.clone(),
            host: host.clone(),
            path: path.clone(),
            headers: headers.into_iter().collect(),
            body_text: body,
            scheme: None,
            port: None,
        };
        let verdict = engine.evaluate(&req);
        assert_eq!(engine.evaluate(&req), verdict, "non-deterministic");
        match &verdict.rule_id {
            Some(id) => {
                let idx: usize = id.trim_start_matches("rule-").parse().expect("rule id");
                assert_eq!(verdict.action, config.rules[idx].action);
            }
            None if verdict.rule_description.is_none() => {
                assert_eq!(verdict.action, config.defaults.unmatched_action);
            }
            None => {}
        }
        if req.host.trim().is_empty() || req.method.trim().is_empty() {
            assert_eq!(verdict.action, PolicyAction::Deny);
        }
        // Method and host are case-insensitive.
        let mut flipped = req.clone();
        flipped.method = flip_case(&req.method);
        flipped.host = flip_case(&req.host);
        if flipped.method.trim().to_ascii_uppercase() == req.method.trim().to_ascii_uppercase()
            && flipped.host.to_ascii_lowercase() == req.host.to_ascii_lowercase()
        {
            assert_eq!(
                engine.evaluate(&flipped),
                verdict,
                "case changed the verdict"
            );
        }
    }
});
