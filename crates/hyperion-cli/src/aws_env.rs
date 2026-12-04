//! v0.4 AWS credential broker: the child's AWS environment for one `hyp run`.
//!
//! The child gets ghost credentials only. To stop SDKs from falling back to real credentials
//! elsewhere in the chain, `AWS_SHARED_CREDENTIALS_FILE` and `AWS_CONFIG_FILE` point at empty
//! per-run files, IMDS is disabled, and every other credential source variable is removed.

use std::path::PathBuf;

use anyhow::{Context, Result};
use hyperion_core::SecretValue;
use hyperion_proxy::AwsGhostCredentials;
use tempfile::TempDir;

/// Set by the broker (and therefore stripped from `.env` config / ghost bindings).
pub const AWS_SET_ENV_VARS: [&str; 5] = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CONFIG_FILE",
    "AWS_EC2_METADATA_DISABLED",
];

/// Credential-chain variables removed from the child so nothing but the ghost pair resolves.
pub const AWS_REMOVED_ENV_VARS: [&str; 14] = [
    "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN",
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
    "AWS_ROLE_SESSION_NAME",
    "AWS_CREDENTIAL_EXPIRATION",
    "AWS_SIGV4A_SIGNING_REGION_SET",
    "AWS_SSO_SESSION",
];

/// Per-run AWS environment. The temp dir (two empty files) is removed on drop.
pub struct AwsChildEnv {
    _dir: TempDir,
    pub vars: Vec<(String, SecretValue)>,
}

/// `true` for a variable the broker manages (set or removed), case-insensitively.
pub fn is_broker_managed_aws_var(name: &str) -> bool {
    AWS_SET_ENV_VARS
        .iter()
        .chain(AWS_REMOVED_ENV_VARS.iter())
        .any(|v| v.eq_ignore_ascii_case(name))
}

pub fn prepare_aws_child_env(ghost: &AwsGhostCredentials) -> Result<AwsChildEnv> {
    let dir = tempfile::Builder::new()
        .prefix("hyp-aws-")
        .tempdir()
        .context("failed to create the per-run AWS config directory")?;
    let creds: PathBuf = dir.path().join("credentials");
    let config: PathBuf = dir.path().join("config");
    for path in [&creds, &config] {
        std::fs::write(path, b"")
            .with_context(|| format!("failed to create {}", path.display()))?;
    }
    let vars = vec![
        (
            "AWS_ACCESS_KEY_ID".to_owned(),
            SecretValue::new(ghost.access_key_id.as_str()),
        ),
        (
            "AWS_SECRET_ACCESS_KEY".to_owned(),
            SecretValue::new(ghost.secret_access_key.expose()),
        ),
        (
            "AWS_SHARED_CREDENTIALS_FILE".to_owned(),
            SecretValue::new(creds.to_string_lossy()),
        ),
        (
            "AWS_CONFIG_FILE".to_owned(),
            SecretValue::new(config.to_string_lossy()),
        ),
        (
            "AWS_EC2_METADATA_DISABLED".to_owned(),
            SecretValue::new("true"),
        ),
    ];
    Ok(AwsChildEnv { _dir: dir, vars })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_env_holds_only_ghost_values_and_empty_files() {
        let ghost = AwsGhostCredentials {
            access_key_id: "AKIAGHOSTGHOSTGHOST1".to_owned(),
            secret_access_key: SecretValue::new("ghost-secret"),
        };
        let env = prepare_aws_child_env(&ghost).expect("env");
        let get = |k: &str| {
            env.vars
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.expose().to_owned())
        };
        assert_eq!(
            get("AWS_ACCESS_KEY_ID").as_deref(),
            Some("AKIAGHOSTGHOSTGHOST1")
        );
        assert_eq!(
            get("AWS_SECRET_ACCESS_KEY").as_deref(),
            Some("ghost-secret")
        );
        assert_eq!(get("AWS_EC2_METADATA_DISABLED").as_deref(), Some("true"));
        for k in ["AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE"] {
            let p = get(k).expect("path");
            assert_eq!(std::fs::read(&p).expect("read"), b"");
        }
        assert!(is_broker_managed_aws_var("aws_profile"));
        assert!(is_broker_managed_aws_var("AWS_SESSION_TOKEN"));
        assert!(!is_broker_managed_aws_var("AWS_REGION"));
        let dir = PathBuf::from(get("AWS_CONFIG_FILE").expect("p"));
        drop(env);
        assert!(!dir.exists());
    }
}
