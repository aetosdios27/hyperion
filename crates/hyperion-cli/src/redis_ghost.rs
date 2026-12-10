//! Ghost Redis wiring for `hyperion run`: which env bindings become Redis grants, one loopback
//! listener per granted DSN, and the child-facing DSN that replaces the placeholder.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use hyperion_core::{
    AuditLedger, SecretVault, build_ghost_redis_session_dsn, ghost_redis_user_for, parse_redis_dsn,
};
use hyperion_proxy::{
    EscalationCoordinator, RedisProxyConfig, RedisProxyHandle, generate_operator_token,
    start_redis_proxy,
};
use zeroize::Zeroizing;

use crate::dotenv::{DbGrant, UrlTemplates, db_url, grant_vault};

/// Env bindings whose placeholder resolves to a `redis://` / `rediss://` DSN:
/// `(env var, listener grant, database index)`.
pub(crate) fn redis_bindings(
    bindings: &[(String, String)],
    vault: &Arc<dyn SecretVault>,
    templates: &UrlTemplates,
) -> Vec<(String, DbGrant, u32)> {
    bindings
        .iter()
        .filter_map(|(env_var, placeholder)| {
            let (grant, url) = db_url(env_var, placeholder, vault.as_ref(), templates)?;
            let dsn = parse_redis_dsn(url.expose())?;
            Some((env_var.clone(), grant, dsn.db))
        })
        .collect()
}

/// Running Ghost Redis listeners for one daemon: (grant, ghost user, handle).
#[derive(Default)]
pub(crate) struct RedisGhosts {
    listeners: Vec<(DbGrant, String, RedisProxyHandle)>,
    token: Option<Zeroizing<String>>,
}

impl RedisGhosts {
    /// The child-facing DSN for a grant, or `None` without a listener.
    pub(crate) fn child_dsn(&self, grant: &DbGrant, db: u32) -> Option<String> {
        let token = self.token.as_ref()?;
        let (_, user, handle) = self.listeners.iter().find(|(g, _, _)| g == grant)?;
        Some(build_ghost_redis_session_dsn(
            user,
            token.as_str(),
            handle.local_addr.port(),
            db,
        ))
    }

    /// Loopback addresses of the running listeners (relayed into a `--strict` sandbox).
    pub(crate) fn listener_addrs(&self) -> impl Iterator<Item = std::net::SocketAddr> + '_ {
        self.listeners
            .iter()
            .map(|(_, _, handle)| handle.local_addr)
    }

    pub(crate) async fn shutdown(self) {
        for (_, _, handle) in self.listeners {
            handle.shutdown().await;
        }
    }
}

pub(crate) struct RedisGhostParams<'a> {
    pub(crate) grants: &'a BTreeSet<DbGrant>,
    pub(crate) vault: Arc<dyn SecretVault>,
    pub(crate) coordinator: Arc<EscalationCoordinator>,
    pub(crate) ledger: Arc<AuditLedger>,
    pub(crate) escalation_timeout_secs: u64,
    pub(crate) host_scopes: BTreeMap<String, Vec<String>>,
}

/// Starts one loopback listener per granted DSN with a fresh per-run password.
pub(crate) async fn start_redis_ghosts(params: RedisGhostParams<'_>) -> Result<RedisGhosts> {
    let token = generate_operator_token();
    let mut ghosts = RedisGhosts {
        listeners: Vec::with_capacity(params.grants.len()),
        token: Some(token.clone()),
    };
    for grant in params.grants {
        let placeholder = &grant.0;
        let ghost_user = ghost_redis_user_for(placeholder);
        let started = start_redis_proxy(RedisProxyConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            vault: grant_vault(&params.vault, grant),
            coordinator: Arc::clone(&params.coordinator),
            ledger: Arc::clone(&params.ledger),
            escalation_timeout_secs: params.escalation_timeout_secs,
            upstream_tls_root_store: None,
            session_token: token.clone(),
            placeholder: placeholder.clone(),
            ghost_user: ghost_user.clone(),
            upstream_host_scope: params.host_scopes.get(placeholder).cloned(),
        })
        .await;
        match started {
            Ok(handle) => ghosts.listeners.push((grant.clone(), ghost_user, handle)),
            Err(err) => {
                ghosts.shutdown().await;
                return Err(anyhow::Error::new(err))
                    .context("failed to start a Ghost Redis loopback listener");
            }
        }
    }
    Ok(ghosts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperion_core::{InMemoryVault, SecretValue};

    #[test]
    fn only_redis_dsns_become_grants() {
        let vault = Arc::new(InMemoryVault::new());
        vault
            .set(
                "HYP_GHOST_CACHE",
                SecretValue::new("rediss://u:p@cache:6380/4".to_owned()),
            )
            .expect("set");
        vault
            .set(
                "HYP_GHOST_DB",
                SecretValue::new("postgres://u:p@db/app".to_owned()),
            )
            .expect("set");
        vault
            .set("HYP_GHOST_KEY", SecretValue::new("sk-live-123".to_owned()))
            .expect("set");
        let vault: Arc<dyn SecretVault> = vault;
        let bindings = vec![
            ("REDIS_URL".to_owned(), "HYP_GHOST_CACHE".to_owned()),
            ("DATABASE_URL".to_owned(), "HYP_GHOST_DB".to_owned()),
            ("API_KEY".to_owned(), "HYP_GHOST_KEY".to_owned()),
            ("MISSING".to_owned(), "HYP_GHOST_NOPE".to_owned()),
        ];
        assert_eq!(
            redis_bindings(&bindings, &vault, &UrlTemplates::new()),
            vec![(
                "REDIS_URL".to_owned(),
                ("HYP_GHOST_CACHE".to_owned(), None),
                4
            )]
        );
    }

    #[test]
    fn no_listener_means_no_child_dsn() {
        assert!(
            RedisGhosts::default()
                .child_dsn(&("HYP_GHOST_CACHE".to_owned(), None), 0)
                .is_none()
        );
    }
}
