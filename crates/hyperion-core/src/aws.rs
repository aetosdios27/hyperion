//! AWS credential broker: `[aws]` policy table, ghost credential derivation, real-credential
//! parsing, and service/action classification for requests to AWS endpoints.
//!
//! The child only ever holds a ghost access key id (derived from the vault placeholder) and a
//! random per-run ghost secret. The proxy verifies each SigV4 request against the ghost secret
//! and re-signs it with the real credentials stored in the vault (see `aws_sigv4`).

use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::aws_sigv4::{AwsSigError, is_valid_access_key_id, percent_decode_strict};
use crate::ghost::{SecretValue, is_valid_placeholder};
use crate::policy::normalize_host;

/// Default vault placeholder holding the real AWS credentials.
pub const DEFAULT_AWS_PLACEHOLDER: &str = "HYP_GHOST_AWS";
/// Upper bound on patterns in each `[aws]` list.
pub const MAX_AWS_PATTERNS: usize = 256;
/// Upper bound on one pattern / service name.
pub const MAX_AWS_PATTERN_LEN: usize = 128;
/// Upper bound on the vault value holding the real credentials.
pub const MAX_AWS_CREDENTIALS_BYTES: usize = 8 * 1024;
/// Upper bound on a form body scanned for `Action=`.
pub const MAX_ACTION_SCAN_BYTES: usize = 64 * 1024;

/// Actions whose responses contain fresh credentials. Brokering them would hand REAL
/// (temporary) credentials to the child, so they are always denied and cannot be re-enabled
/// from policy.
pub const CREDENTIAL_RETURNING_ACTIONS: &[&str] = &[
    "sts:AssumeRole*",
    "sts:GetSessionToken",
    "sts:GetFederationToken",
    "sts:AssumeRoot",
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:CreateServiceSpecificCredential",
    "iam:ResetServiceSpecificCredential",
    "sts:GetWebIdentityToken",
    "sso:*",
    "awsssoportal:GetRoleCredentials",
    "sso-oidc:CreateToken*",
    "cognito-identity:GetCredentialsForIdentity",
    "cognito-identity:GetOpenIdToken*",
    "ecr:GetAuthorizationToken",
    "ecr-public:GetAuthorizationToken",
    "codeartifact:GetAuthorizationToken",
    "redshift:GetClusterCredentials*",
    "redshift-serverless:GetCredentials",
    "s3:CreateSession",
    "s3express:CreateSession",
    "rds-db:connect",
];

/// Default `allow` patterns: strict allowlist of non-secret read-only operations.
/// Every action not matched here freezes by default (`unmatched_action = "freeze"`).
pub fn default_aws_allow() -> Vec<String> {
    [
        "sts:GetCallerIdentity",
        "s3:GetObject",
        "s3:HeadObject",
        "s3:ListBucket",
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:HeadBucket",
        "ec2:Describe*",
        "rds:Describe*",
        "ecs:Describe*",
        "ecs:List*",
        "eks:Describe*",
        "eks:List*",
        "iam:List*",
        "iam:Get*",
        "logs:Describe*",
        "logs:GetLogEvents",
        "logs:FilterLogEvents",
        "lambda:List*",
        "lambda:GetFunctionConfiguration",
        "dynamodb:GetItem",
        "dynamodb:BatchGetItem",
        "dynamodb:Query",
        "dynamodb:Scan",
        "dynamodb:DescribeTable",
        "dynamodb:ListTables",
        "cloudformation:ListStacks",
        "cloudformation:ListStackResources",
        "cloudformation:DescribeStackEvents",
        "cloudwatch:GetMetric*",
        "cloudwatch:ListMetrics",
        "cloudwatch:DescribeAlarms",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// Default action for AWS operations that match neither `deny`, `allow`, nor `escalate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AwsUnmatchedAction {
    /// Freeze-and-Escalate any operation not explicitly allowlisted (default, fail-closed).
    #[default]
    Freeze,
    /// Defer to the regular HTTP policy engine.
    Allow,
}

fn default_placeholder() -> String {
    DEFAULT_AWS_PLACEHOLDER.to_owned()
}

/// Default escalation patterns: identity, org-wide and destructive operations.
pub fn default_aws_escalate() -> Vec<String> {
    [
        "iam:*",
        "organizations:*",
        "sts:*",
        "s3:DeleteBucket",
        "s3:DeleteBucketPolicy",
        "s3:PutBucketPolicy",
        "s3:PutBucketAcl",
        "s3:DeleteObjects",
        "ec2:TerminateInstances",
        "ec2:Delete*",
        "rds:Delete*",
        "dynamodb:DeleteTable",
        "lambda:Delete*",
        "kms:ScheduleKeyDeletion",
        "kms:DisableKey",
        "cloudformation:DeleteStack",
        "secretsmanager:GetSecretValue",
        "secretsmanager:Delete*",
        "route53:ChangeResourceRecordSets",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// `[aws]` table in `hyperion.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsConfig {
    /// Opt-in. `hyp run --aws` enables the broker for one run regardless.
    #[serde(default)]
    pub enabled: bool,
    /// Vault placeholder holding the real credentials (`AKID:SECRET[:TOKEN]` or JSON).
    #[serde(default = "default_placeholder")]
    pub credentials: String,
    /// Signing services the child may call. Empty means every service.
    #[serde(default)]
    pub allowed_services: Vec<String>,
    /// `service:Action` globs exempt from `escalate` (never from the hard denylist or `deny`).
    /// Defaults to `sts:GetCallerIdentity`.
    #[serde(default = "default_aws_allow")]
    pub allow: Vec<String>,
    /// `service:Action` globs that Freeze-and-Escalate. Replaces the defaults when set.
    #[serde(default = "default_aws_escalate")]
    pub escalate: Vec<String>,
    /// Additional `service:Action` globs to deny outright.
    #[serde(default)]
    pub deny: Vec<String>,
    /// Extra endpoint hosts treated as AWS (e.g. LocalStack `localhost`). Exact host match.
    #[serde(default)]
    pub extra_hosts: Vec<String>,
    /// Let requests signed with credentials other than the ghost pass through untouched.
    /// Off by default: a foreign key in the child means it found real credentials.
    #[serde(default)]
    pub allow_foreign_credentials: bool,
    /// Action when an operation matches neither `deny`, `allow`, nor `escalate`.
    /// Defaults to `freeze` (strict read-only allowlist).
    #[serde(default)]
    pub unmatched_action: AwsUnmatchedAction,
}

impl Default for AwsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            credentials: default_placeholder(),
            allowed_services: Vec::new(),
            allow: default_aws_allow(),
            escalate: default_aws_escalate(),
            deny: Vec::new(),
            extra_hosts: Vec::new(),
            allow_foreign_credentials: false,
            unmatched_action: AwsUnmatchedAction::Freeze,
        }
    }
}

fn valid_service_glob(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_AWS_PATTERN_LEN
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'*')
        })
}

fn valid_action_glob(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_AWS_PATTERN_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'*' || b == b'-')
}

impl AwsConfig {
    /// Validates the table; returns a human-readable reason on failure.
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_placeholder(&self.credentials) {
            return Err("credentials must be a HYP_GHOST_* placeholder".to_owned());
        }
        for (name, list) in [
            ("escalate", &self.escalate),
            ("deny", &self.deny),
            ("allow", &self.allow),
        ] {
            if list.len() > MAX_AWS_PATTERNS {
                return Err(format!("{name} has more than {MAX_AWS_PATTERNS} entries"));
            }
            for pat in list {
                let Some((svc, act)) = pat.split_once(':') else {
                    return Err(format!("{name} entry '{pat}' must be service:Action"));
                };
                if !valid_service_glob(svc) || !valid_action_glob(act) {
                    return Err(format!(
                        "{name} entry '{pat}' is not a valid service:Action glob"
                    ));
                }
            }
        }
        if self.allowed_services.len() > MAX_AWS_PATTERNS {
            return Err("allowed_services has too many entries".to_owned());
        }
        for svc in &self.allowed_services {
            if !valid_service_glob(svc) || svc.contains('*') {
                return Err(format!(
                    "allowed_services entry '{svc}' is not a service name"
                ));
            }
        }
        if self.extra_hosts.len() > MAX_AWS_PATTERNS {
            return Err("extra_hosts has too many entries".to_owned());
        }
        for host in &self.extra_hosts {
            let n = normalize_host(host);
            if n.is_empty() || n.contains('*') || n.contains('/') {
                return Err(format!("extra_hosts entry '{host}' is not a host name"));
            }
        }
        Ok(())
    }
}

/// Case-insensitive glob with `*` only (matches any run, including empty).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let t: Vec<u8> = text.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] != b'*' && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn pattern_matches(pattern: &str, service: &str, action: &str) -> bool {
    match pattern.split_once(':') {
        Some((svc, act)) => glob_match(svc, service) && glob_match(act, action),
        None => false,
    }
}

// ---------------------------------------------------------------------------------------------
// Hosts and classification
// ---------------------------------------------------------------------------------------------

const AWS_HOST_SUFFIXES: &[&str] = &[".amazonaws.com", ".amazonaws.com.cn", ".api.aws"];

/// `true` for any host under `*.amazonaws.com`, `*.amazonaws.com.cn` or `*.api.aws` (port
/// stripped). This includes customer-controlled shapes; see [`is_aws_service_endpoint`].
pub fn is_aws_host(host: &str) -> bool {
    let h = normalize_host(host);
    AWS_HOST_SUFFIXES
        .iter()
        .any(|sfx| h.ends_with(sfx) && h.len() > sfx.len())
}

fn aws_host_labels(host: &str) -> Option<Vec<String>> {
    let h = normalize_host(host);
    let stem = AWS_HOST_SUFFIXES
        .iter()
        .find_map(|sfx| h.strip_suffix(sfx))?;
    let labels: Vec<String> = stem.split('.').map(ToOwned::to_owned).collect();
    labels
        .iter()
        .all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        .then_some(labels)
}

/// `us-east-1`, `eu-central-2`, `us-gov-west-1`, `cn-north-1`, `us-isob-east-1`, ...
fn is_region(label: &str) -> bool {
    let parts: Vec<&str> = label.split('-').collect();
    let (geo, rest) = match parts.as_slice() {
        [geo, rest @ ..] => (*geo, rest),
        [] => return false,
    };
    let rest = match rest {
        [p, more @ ..] if matches!(*p, "gov" | "iso" | "isob" | "isoe" | "isof") => more,
        r => r,
    };
    geo.len() == 2
        && geo.bytes().all(|b| b.is_ascii_lowercase())
        && matches!(rest, [dir, n] if !dir.is_empty()
            && dir.bytes().all(|b| b.is_ascii_lowercase())
            && (1..=2).contains(&n.len())
            && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Labels that only appear in customer-resource hostnames (EC2 public DNS, ELB, S3 static
/// websites, API Gateway / VPC endpoints, RDS/ElastiCache/OpenSearch resource endpoints).
fn is_customer_label(l: &str) -> bool {
    l == "compute"
        || l.starts_with("compute-")
        || l == "elb"
        || l.starts_with("s3-website")
        || l == "execute-api"
        || l == "vpce"
        || l == "cache"
        || (l.starts_with("ec2-") && l.as_bytes().get(4).is_some_and(u8::is_ascii_digit))
        || l.starts_with("ip-")
}

fn is_s3_endpoint_label(l: &str) -> bool {
    l == "s3"
        || l == "s3-accesspoint"
        || l == "s3-control"
        || l == "s3-external-1"
        || l.starts_with("s3express")
        || l.strip_prefix("s3-").is_some_and(is_region)
        || l.strip_prefix("s3-fips-").is_some_and(is_region)
}

/// AWS-defined prefixes in front of a service label (`api.ecr`, `runtime.sagemaker`,
/// `portal.sso`, `data.iot`, ...).
const ENDPOINT_PREFIXES: &[&str] = &["api", "runtime", "data", "portal", "streams"];

/// `true` only for recognised AWS *service* endpoint shapes:
/// `service[.region]`, `service.dualstack.region`, `prefix.service.region`, and the S3
/// bucket virtual-host / path / access-point / directory-bucket forms. Customer-resource
/// hostnames (EC2 public DNS, ELB, S3 websites, execute-api, VPC endpoints) are excluded.
pub fn is_aws_service_endpoint(host: &str) -> bool {
    let Some(labels) = aws_host_labels(host) else {
        return false;
    };
    if labels.iter().any(|l| is_customer_label(l)) {
        return false;
    }
    let l: Vec<&str> = labels.iter().map(String::as_str).collect();
    // S3: `[bucket labels...].<s3 endpoint>[.dualstack][.region]` (bucket names may be dotted).
    if let Some(i) = l.iter().position(|x| is_s3_endpoint_label(x)) {
        return match &l[i + 1..] {
            [] => true,
            [r] => is_region(r),
            ["dualstack", r] => is_region(r),
            _ => false,
        };
    }
    match l.as_slice() {
        [_svc] => true,
        [_svc, r] if is_region(r) => true,
        [_svc, "dualstack", r] if is_region(r) => true,
        [p, _svc, r] if ENDPOINT_PREFIXES.contains(p) && is_region(r) => true,
        _ => false,
    }
}

/// Signing name for a host-derived service label (`email` → `ses`, ...).
fn alias_service(label: &str) -> String {
    match label {
        "email" => "ses",
        "oidc" => "sso-oidc",
        "s3express" => "s3",
        other => other,
    }
    .to_owned()
}

/// Best-effort signing service derived from the endpoint host (independent of what the
/// client claims in its credential scope), e.g. `bucket.s3.us-east-1.amazonaws.com` → `s3`.
pub fn aws_service_from_host(host: &str) -> Option<String> {
    let labels = aws_host_labels(host)?;
    // Interface VPC endpoints (`vpce-<id>[-<az>].[prefix.]<service>.<region>.vpce...`) are
    // only trusted via `[aws] extra_hosts`; their service comes from the signed scope.
    if labels.last().is_some_and(|l| l == "vpce") {
        return None;
    }
    if labels.iter().any(|l| is_s3_endpoint_label(l)) {
        return Some("s3".to_owned());
    }
    let first = labels.first()?;
    if first == "portal" && labels.get(1).is_some_and(|l| l == "sso") {
        return Some("awsssoportal".to_owned());
    }
    let svc = if ENDPOINT_PREFIXES.contains(&first.as_str()) && labels.len() >= 3 {
        labels.get(1)?
    } else {
        first
    };
    let svc = svc.strip_suffix("-fips").unwrap_or(svc);
    (!svc.is_empty()).then(|| alias_service(svc))
}

/// What a request does, as far as the broker can tell cheaply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsOperation {
    /// Signing service from the (verified) credential scope.
    pub service: String,
    /// Service derived from the host, when derivable.
    pub host_service: Option<String>,
    /// API action, when derivable from the service's own protocol.
    pub action: Option<String>,
    /// The selector carried inputs the classifier does not recognise (e.g. an unknown S3
    /// subresource): `[aws] allow` exemptions never apply, deny/escalate still do.
    pub uncertain: bool,
}

impl AwsOperation {
    /// `service:Action` (or `service:<unknown>`) for audit rows.
    pub fn label(&self) -> String {
        format!(
            "{}:{}",
            self.service,
            self.action.as_deref().unwrap_or("<unknown>")
        )
    }
}

fn valid_action_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_AWS_PATTERN_LEN && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Services that speak the AWS query protocol (`Action=` selects the operation).
const QUERY_PROTOCOL_SERVICES: &[&str] = &[
    "sts",
    "iam",
    "ec2",
    "sns",
    "rds",
    "elasticloadbalancing",
    "autoscaling",
    "cloudformation",
    "monitoring",
    "ses",
    "redshift",
    "elasticache",
    "elasticbeanstalk",
    "sdb",
    "cloudsearch",
    "importexport",
];

/// Services whose credential-issuing operations are REST paths.
const REST_CREDENTIAL_SERVICES: &[&str] = &["sso-oidc", "awsssoportal", "codeartifact"];

/// REST-protocol services where `X-Amz-Target` is NEVER an operation selector.
const REST_PROTOCOL_SERVICES: &[&str] = &[
    "lambda",
    "eks",
    "apigateway",
    "execute-api",
    "route53",
    "cloudfront",
];

/// Credential-issuing services: an operation that cannot be classified there is denied.
pub const CREDENTIAL_ISSUING_SERVICES: &[&str] = &[
    "sts",
    "sso",
    "sso-oidc",
    "awsssoportal",
    "cognito-identity",
    "codeartifact",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    S3,
    Query,
    RestCredential,
    Rest,
    Json,
}

fn protocol_of(service: &str) -> Protocol {
    if service == "s3" || service == "s3express" || service.starts_with("s3-") {
        Protocol::S3
    } else if QUERY_PROTOCOL_SERVICES.contains(&service) {
        Protocol::Query
    } else if REST_CREDENTIAL_SERVICES.contains(&service) {
        Protocol::RestCredential
    } else if REST_PROTOCOL_SERVICES.contains(&service) {
        Protocol::Rest
    } else {
        Protocol::Json
    }
}

/// All `Action` values in a query/form string. Parameter names are percent-decoded.
fn form_actions(form: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for pair in form.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_strict(k, "query").map_err(|e| e.to_string())?;
        if key.eq_ignore_ascii_case(b"action") {
            let decoded = percent_decode_strict(v, "Action").map_err(|e| e.to_string())?;
            let s = String::from_utf8(decoded).map_err(|_| "non-UTF-8 Action".to_owned())?;
            if !valid_action_name(&s) {
                return Err("malformed Action parameter".to_owned());
            }
            out.push(s);
        }
    }
    Ok(out)
}

/// S3 subresources that select a configuration operation: `(name, object stem, bucket stem)`.
/// The action is the method verb (`Get`/`Put`/`Delete`) followed by the stem.
const S3_CONFIG_SUBRESOURCES: &[(&str, &str, &str)] = &[
    ("acl", "ObjectAcl", "BucketAcl"),
    ("tagging", "ObjectTagging", "BucketTagging"),
    ("policy", "BucketPolicy", "BucketPolicy"),
    ("policyStatus", "BucketPolicyStatus", "BucketPolicyStatus"),
    ("retention", "ObjectRetention", "ObjectRetention"),
    ("legal-hold", "ObjectLegalHold", "ObjectLegalHold"),
    ("attributes", "ObjectAttributes", "ObjectAttributes"),
    ("torrent", "ObjectTorrent", "ObjectTorrent"),
    ("versioning", "BucketVersioning", "BucketVersioning"),
    (
        "lifecycle",
        "LifecycleConfiguration",
        "LifecycleConfiguration",
    ),
    ("cors", "BucketCORS", "BucketCORS"),
    ("website", "BucketWebsite", "BucketWebsite"),
    (
        "replication",
        "ReplicationConfiguration",
        "ReplicationConfiguration",
    ),
    (
        "encryption",
        "EncryptionConfiguration",
        "EncryptionConfiguration",
    ),
    ("location", "BucketLocation", "BucketLocation"),
    ("logging", "BucketLogging", "BucketLogging"),
    ("notification", "BucketNotification", "BucketNotification"),
    (
        "object-lock",
        "BucketObjectLockConfiguration",
        "BucketObjectLockConfiguration",
    ),
    (
        "publicAccessBlock",
        "BucketPublicAccessBlock",
        "BucketPublicAccessBlock",
    ),
    (
        "ownershipControls",
        "BucketOwnershipControls",
        "BucketOwnershipControls",
    ),
    (
        "requestPayment",
        "BucketRequestPayment",
        "BucketRequestPayment",
    ),
    (
        "accelerate",
        "AccelerateConfiguration",
        "AccelerateConfiguration",
    ),
    (
        "analytics",
        "AnalyticsConfiguration",
        "AnalyticsConfiguration",
    ),
    (
        "inventory",
        "InventoryConfiguration",
        "InventoryConfiguration",
    ),
    ("metrics", "MetricsConfiguration", "MetricsConfiguration"),
    (
        "intelligent-tiering",
        "IntelligentTieringConfiguration",
        "IntelligentTieringConfiguration",
    ),
    (
        "metadataTable",
        "BucketMetadataTableConfiguration",
        "BucketMetadataTableConfiguration",
    ),
];

/// Subresources with method-specific operations (handled in [`s3_action`]).
const S3_OPERATION_SUBRESOURCES: &[&str] = &[
    "session", "uploads", "uploadId", "versions", "delete", "restore", "select",
];

/// Ordinary S3 request parameters that do not select an operation.
const S3_PLAIN_PARAMS: &[&str] = &[
    "prefix",
    "delimiter",
    "marker",
    "max-keys",
    "list-type",
    "continuation-token",
    "start-after",
    "encoding-type",
    "fetch-owner",
    "versionId",
    "partNumber",
    "key-marker",
    "version-id-marker",
    "upload-id-marker",
    "max-uploads",
    "max-parts",
    "part-number-marker",
    "id",
    "x-id",
    "select-type",
    "optional-object-attributes",
];

fn s3_query_keys(q: &str) -> Result<Vec<String>, String> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let k = p.split_once('=').map_or(p, |(k, _)| k);
            let d = percent_decode_strict(k, "query").map_err(|e| e.to_string())?;
            String::from_utf8(d).map_err(|_| "non-UTF-8 S3 query parameter".to_owned())
        })
        .collect()
}

/// `(action, uncertain)` for an S3 REST request. Subresources are classified before the
/// object/bucket defaults; an unrecognised query key marks the result uncertain.
fn s3_action(
    method: &str,
    path: &str,
    query: Option<&str>,
    host: &str,
    copy: bool,
) -> Result<(Option<String>, bool), String> {
    // S3 Control (account-level APIs) is never classified as bucket/object operations: it
    // is always uncertain, so it escalates.
    if aws_host_labels(host).is_some_and(|l| l.iter().any(|x| x == "s3-control")) {
        return Ok((None, true));
    }
    let keys = s3_query_keys(query.unwrap_or(""))?;
    let has = |name: &str| keys.iter().any(|k| k == name);
    let h = normalize_host(host);
    // Virtual-hosted style (`bucket.s3...`) puts the bucket in the host; path style in the path.
    let first_label = h.split('.').next().unwrap_or("");
    // S3 PrivateLink: `bucket.vpce-<id>.s3.<region>.vpce...` is always path-style; any other
    // vpce form (`accesspoint.`, `control.`, ...) is not modelled here and is uncertain.
    let vpce = aws_host_labels(host).is_some_and(|l| l.last().is_some_and(|x| x == "vpce"));
    let vpce_uncertain = vpce && first_label != "bucket";
    let virtual_hosted = !vpce && !first_label.is_empty() && !is_s3_endpoint_label(first_label);
    let trimmed = path.trim_start_matches('/');
    let has_key = if virtual_hosted {
        !trimmed.is_empty()
    } else {
        trimmed.split_once('/').is_some_and(|(_, k)| !k.is_empty())
    };

    let config: Vec<&(&str, &str, &str)> = S3_CONFIG_SUBRESOURCES
        .iter()
        .filter(|(name, _, _)| has(name))
        .collect();
    let operation_subs = S3_OPERATION_SUBRESOURCES.iter().filter(|n| has(n)).count();
    // `uploadId` legitimately accompanies `partNumber` only; any two selectors conflict.
    if config.len() + operation_subs > 1 {
        return Err("conflicting S3 subresources".to_owned());
    }
    let uncertain = vpce_uncertain
        || keys.iter().any(|k| {
            !(S3_CONFIG_SUBRESOURCES.iter().any(|(n, _, _)| n == k)
                || S3_OPERATION_SUBRESOURCES.contains(&k.as_str())
                || S3_PLAIN_PARAMS.contains(&k.as_str())
                || k.starts_with("response-")
                || k.to_ascii_lowercase().starts_with("x-amz-"))
        });

    if let Some((_, object_stem, bucket_stem)) = config.first() {
        let verb = match method {
            "GET" | "HEAD" => "Get",
            "PUT" => "Put",
            "DELETE" => "Delete",
            _ => return Ok((None, uncertain)),
        };
        let stem = if has_key { object_stem } else { bucket_stem };
        return Ok((Some(format!("{verb}{stem}")), uncertain));
    }
    let action = match method {
        // S3 Express directory buckets: returns session credentials.
        "GET" if has("session") => "CreateSession",
        "GET" | "HEAD" if has("uploads") => "ListBucketMultipartUploads",
        "GET" | "HEAD" if has("uploadId") => "ListMultipartUploadParts",
        "GET" | "HEAD" if has("versions") => "ListBucketVersions",
        "DELETE" if has("uploadId") => "AbortMultipartUpload",
        "POST" if has("delete") => "DeleteObjects",
        "POST" if has("uploads") => "CreateMultipartUpload",
        "POST" if has("uploadId") => "CompleteMultipartUpload",
        "POST" if has("restore") => "RestoreObject",
        "POST" if has("select") => "SelectObjectContent",
        "PUT" if has("uploadId") && copy => "UploadPartCopy",
        "PUT" if has("uploadId") => "UploadPart",
        _ if operation_subs > 0 => return Ok((None, uncertain)),
        "DELETE" if has_key => "DeleteObject",
        "DELETE" => "DeleteBucket",
        "PUT" if has_key && copy => "CopyObject",
        "PUT" if has_key => "PutObject",
        "PUT" => "CreateBucket",
        "GET" | "HEAD" if has_key => "GetObject",
        "GET" | "HEAD" => "ListBucket",
        _ => return Ok((None, uncertain)),
    };
    Ok((Some(action.to_owned()), uncertain))
}

fn rest_credential_action(service: &str, path: &str) -> Option<String> {
    let action = match (service, path.trim_end_matches('/')) {
        ("sso-oidc", "/token") => "CreateToken",
        ("sso-oidc", "/client/register") => "RegisterClient",
        ("sso-oidc", "/device_authorization") => "StartDeviceAuthorization",
        ("awsssoportal", "/federation/credentials") => "GetRoleCredentials",
        ("awsssoportal", "/assignment/roles") => "ListAccountRoles",
        ("awsssoportal", "/assignment/accounts") => "ListAccounts",
        ("awsssoportal", "/logout") => "Logout",
        ("codeartifact", "/v1/authorization-token") => "GetAuthorizationToken",
        _ => return None,
    };
    Some(action.to_owned())
}

fn rest_service_action(service: &str, method: &str, path: &str) -> Option<String> {
    if service != "lambda" || !method.eq_ignore_ascii_case("GET") {
        return None;
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed == "/2015-03-31/functions" {
        return Some("ListFunctions".to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix("/2015-03-31/functions/")
        && let Some(name) = rest.strip_suffix("/configuration")
        && !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.to_ascii_lowercase().contains("%2f")
        && name != "."
        && name != ".."
    {
        return Some("GetFunctionConfiguration".to_owned());
    }
    None
}

/// Derives service and action using ONLY the operation selector of the service's protocol:
/// S3 REST rules for S3, `Action` for query services, `X-Amz-Target` (or the RPCv2 path) for
/// JSON services. Ambiguous or conflicting selectors are an error (the broker denies).
pub fn classify_aws_request(
    service: &str,
    host: &str,
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<AwsOperation, String> {
    let host_service = aws_service_from_host(host);
    let protocol = protocol_of(service);
    if let Some(hs) = host_service.as_deref()
        && protocol_of(hs) != protocol
    {
        return Err(format!(
            "credential scope service '{service}' does not match the endpoint's protocol"
        ));
    }
    let targets: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-amz-target"))
        .map(|(_, v)| v.as_str())
        .collect();
    let is_form = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type")
            && v.to_ascii_lowercase()
                .starts_with("application/x-www-form-urlencoded")
    });

    let mut uncertain = false;
    let action = match protocol {
        Protocol::S3 => {
            // `x-amz-copy-source` (which the broker requires to be signed) turns a PUT into
            // a server-side copy that READS another object.
            let copy = headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("x-amz-copy-source"));
            let (action, u) = s3_action(&method.to_ascii_uppercase(), path, query, host, copy)?;
            uncertain = u;
            action
        }
        Protocol::RestCredential => rest_credential_action(service, path),
        Protocol::Rest => rest_service_action(service, method, path),
        Protocol::Query => {
            if !targets.is_empty() {
                return Err("X-Amz-Target on a query-protocol service".to_owned());
            }
            let mut actions = form_actions(query.unwrap_or(""))?;
            if is_form {
                if body.len() > MAX_ACTION_SCAN_BYTES {
                    return Err("form body too large to classify".to_owned());
                }
                let text =
                    std::str::from_utf8(body).map_err(|_| "non-UTF-8 form body".to_owned())?;
                actions.extend(form_actions(text)?);
            }
            match actions.as_slice() {
                [] => None,
                [one] => Some(one.clone()),
                _ => return Err("duplicate or conflicting Action parameters".to_owned()),
            }
        }
        Protocol::Json => {
            // Smithy RPCv2: `/service/<Name>/operation/<Op>`.
            let segs: Vec<&str> = path.split('/').collect();
            let rpc = (segs.len() == 5
                && segs[1] == "service"
                && segs[3] == "operation"
                && valid_action_name(segs[4]))
            .then(|| segs[4].to_owned());
            match targets.as_slice() {
                [] => rpc,
                [target] => {
                    let a = target.rsplit('.').next().map(str::trim).unwrap_or("");
                    if !valid_action_name(a) {
                        return Err("malformed X-Amz-Target".to_owned());
                    }
                    if rpc.as_deref().is_some_and(|r| r != a) {
                        return Err(
                            "X-Amz-Target disagrees with the RPCv2 operation path".to_owned()
                        );
                    }
                    Some(a.to_owned())
                }
                _ => return Err("multiple X-Amz-Target headers".to_owned()),
            }
        }
    };
    Ok(AwsOperation {
        service: service.to_owned(),
        host_service,
        action,
        uncertain,
    })
}

/// Outcome of the `[aws]` policy for one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AwsVerdict {
    /// Blocked outright (credential-returning action, `deny` list, service not allowed).
    Deny { rule_id: String, reason: String },
    /// Freeze-and-Escalate.
    Freeze {
        rule_id: String,
        description: String,
    },
    /// No AWS-specific opinion: the regular policy (and `defaults.unmatched_action`) decides.
    Defer,
}

impl AwsConfig {
    /// Evaluates `op` against the hard-coded credential-returning denylist, then `deny`, then
    /// `allowed_services`, then `allow`, then `escalate`. Both the scope service and the
    /// host-derived service are checked; the strictest outcome wins.
    pub fn evaluate(&self, op: &AwsOperation) -> AwsVerdict {
        let action = op.action.as_deref().unwrap_or("");
        let mut services: Vec<&str> = vec![op.service.as_str()];
        if let Some(hs) = op.host_service.as_deref()
            && hs != op.service
        {
            services.push(hs);
        }
        let label = op.label();
        let any = |patterns: Vec<&str>| -> Option<String> {
            patterns
                .into_iter()
                .find(|p| services.iter().any(|s| pattern_matches(p, s, action)))
                .map(ToOwned::to_owned)
        };

        // An operation that cannot be classified on a credential-issuing service cannot be
        // proven safe, so it is treated like the riskiest action of that service.
        let unknown_on_cred_service = op.action.is_none()
            && services
                .iter()
                .any(|s| CREDENTIAL_ISSUING_SERVICES.contains(s));
        if let Some(p) = any(CREDENTIAL_RETURNING_ACTIONS.to_vec())
            .or_else(|| unknown_on_cred_service.then(|| "unclassified-operation".to_owned()))
        {
            return AwsVerdict::Deny {
                rule_id: "aws-credential-returning".to_owned(),
                reason: format!(
                    "AWS action {label} returns credentials and is never brokered (matched {p})"
                ),
            };
        }
        if let Some(p) = any(self.deny.iter().map(String::as_str).collect()) {
            return AwsVerdict::Deny {
                rule_id: format!("aws-deny:{p}"),
                reason: format!("AWS action {label} denied by [aws] deny"),
            };
        }
        if !self.allowed_services.is_empty()
            && !services
                .iter()
                .all(|s| self.allowed_services.iter().any(|a| a == s))
        {
            return AwsVerdict::Deny {
                rule_id: "aws-service-not-allowed".to_owned(),
                reason: format!("AWS service for {label} is not in [aws] allowed_services"),
            };
        }
        // Only a confidently classified action may reach `allow` or the regular policy (and
        // its default allow): an unidentified or uncertain operation always escalates.
        if op.action.is_none() || op.uncertain {
            return AwsVerdict::Freeze {
                rule_id: format!("aws:{label}"),
                description: format!(
                    "AWS {label} could not be classified with certainty and requires approval"
                ),
            };
        }
        let allowed = services
            .iter()
            .all(|s| self.allow.iter().any(|p| pattern_matches(p, s, action)));
        if allowed {
            return AwsVerdict::Defer;
        }
        if let Some(p) = any(self.escalate.iter().map(String::as_str).collect()) {
            return AwsVerdict::Freeze {
                rule_id: format!("aws:{label}"),
                description: format!("AWS {label} requires approval (matched {p})"),
            };
        }
        match self.unmatched_action {
            AwsUnmatchedAction::Freeze => AwsVerdict::Freeze {
                rule_id: format!("aws:{label}"),
                description: format!("AWS {label} is not in [aws] allow and requires approval"),
            },
            AwsUnmatchedAction::Allow => AwsVerdict::Defer,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------------------------

/// Real AWS credentials loaded from the vault. Never logged (Debug is redacted).
#[derive(Debug)]
pub struct AwsCredentials {
    pub access_key_id: SecretValue,
    pub secret_access_key: SecretValue,
    pub session_token: Option<SecretValue>,
}

#[derive(Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct AwsCredentialsJson {
    #[serde(alias = "AccessKeyId", alias = "aws_access_key_id")]
    access_key_id: String,
    #[serde(alias = "SecretAccessKey", alias = "aws_secret_access_key")]
    secret_access_key: String,
    #[serde(default, alias = "SessionToken", alias = "aws_session_token")]
    session_token: Option<String>,
}

fn valid_secret_part(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic())
}

/// Parses the vault value: either JSON `{"access_key_id","secret_access_key","session_token"?}`
/// or `AKID:SECRET[:TOKEN]`. Error messages never contain the value.
pub fn parse_aws_credentials(raw: &str) -> Result<AwsCredentials, AwsSigError> {
    if raw.len() > MAX_AWS_CREDENTIALS_BYTES {
        return Err(AwsSigError::MalformedCredentials("value too large"));
    }
    let raw = raw.trim();
    let (akid, secret, token): (
        Zeroizing<String>,
        Zeroizing<String>,
        Option<Zeroizing<String>>,
    ) = if raw.starts_with('{') {
        let parsed: AwsCredentialsJson = serde_json::from_str(raw)
            .map_err(|_| AwsSigError::MalformedCredentials("invalid JSON credentials"))?;
        (
            Zeroizing::new(parsed.access_key_id.clone()),
            Zeroizing::new(parsed.secret_access_key.clone()),
            parsed.session_token.clone().map(Zeroizing::new),
        )
    } else {
        let mut parts = raw.split(':');
        let (Some(a), Some(s), t, None) = (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AwsSigError::MalformedCredentials(
                "expected AKID:SECRET[:TOKEN] or JSON",
            ));
        };
        (
            Zeroizing::new(a.to_owned()),
            Zeroizing::new(s.to_owned()),
            t.map(|t| Zeroizing::new(t.to_owned())),
        )
    };
    if !is_valid_access_key_id(&akid) {
        return Err(AwsSigError::MalformedCredentials("invalid access key id"));
    }
    if !valid_secret_part(&secret, 256) {
        return Err(AwsSigError::MalformedCredentials(
            "invalid secret access key",
        ));
    }
    let token = match token {
        Some(t) if t.is_empty() => None,
        Some(t) if valid_secret_part(&t, 4096) => Some(SecretValue::new(t.as_str())),
        Some(_) => return Err(AwsSigError::MalformedCredentials("invalid session token")),
        None => None,
    };
    Ok(AwsCredentials {
        access_key_id: SecretValue::new(akid.as_str()),
        secret_access_key: SecretValue::new(secret.as_str()),
        session_token: token,
    })
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Deterministic, syntactically valid ghost access key id for `placeholder`
/// (`AKIA` + 16 base32 chars of a domain-separated SHA-256).
pub fn ghost_access_key_id_for(placeholder: &str) -> String {
    let digest = Sha256::digest(format!("hyperion-aws-ghost-akid:{placeholder}").as_bytes());
    let mut out = String::from("AKIA");
    for b in digest.iter().take(16) {
        out.push(char::from(BASE32[usize::from(b & 0x1f)]));
    }
    out
}

/// Random 40-character ghost secret access key (same alphabet/length as a real one).
pub fn generate_ghost_secret_access_key() -> Zeroizing<String> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut raw = Zeroizing::new([0u8; 40]);
    OsRng.fill_bytes(raw.as_mut());
    let mut out = Zeroizing::new(String::with_capacity(40));
    for b in raw.iter() {
        out.push(char::from(ALPHABET[usize::from(b & 0x3f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn op(service: &str, host: &str, action: Option<&str>) -> AwsOperation {
        AwsOperation {
            service: service.to_owned(),
            host_service: aws_service_from_host(host),
            action: action.map(ToOwned::to_owned),
            uncertain: false,
        }
    }

    #[test]
    fn aws_hosts_are_recognized() {
        assert!(is_aws_host("sts.amazonaws.com"));
        assert!(is_aws_host("bucket.s3.us-east-1.amazonaws.com:443"));
        assert!(is_aws_host("lambda.us-east-1.api.aws"));
        assert!(is_aws_host("ec2.cn-north-1.amazonaws.com.cn"));
        assert!(!is_aws_host("amazonaws.com"));
        assert!(!is_aws_host("evilamazonaws.com"));
        assert!(!is_aws_host("amazonaws.com.evil.example"));
        assert_eq!(
            aws_service_from_host("bucket.s3.us-east-1.amazonaws.com").as_deref(),
            Some("s3")
        );
        assert_eq!(
            aws_service_from_host("ec2-fips.us-east-1.amazonaws.com").as_deref(),
            Some("ec2")
        );
        assert_eq!(
            aws_service_from_host("iam.amazonaws.com").as_deref(),
            Some("iam")
        );
        assert_eq!(aws_service_from_host("example.com"), None);
    }

    #[test]
    fn classifies_actions_from_target_query_form_and_s3() {
        let h = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect()
        };
        let o = classify_aws_request(
            "dynamodb",
            "dynamodb.us-east-1.amazonaws.com",
            "POST",
            "/",
            None,
            &h(&[("X-Amz-Target", "DynamoDB_20120810.DeleteTable")]),
            b"{}",
        );
        assert_eq!(o.expect("classify").action.as_deref(), Some("DeleteTable"));
        let o = classify_aws_request(
            "iam",
            "iam.amazonaws.com",
            "GET",
            "/",
            Some("Action=ListUsers&Version=2010-05-08"),
            &[],
            b"",
        );
        assert_eq!(o.expect("classify").action.as_deref(), Some("ListUsers"));
        let o = classify_aws_request(
            "sts",
            "sts.amazonaws.com",
            "POST",
            "/",
            None,
            &h(&[(
                "content-type",
                "application/x-www-form-urlencoded; charset=utf-8",
            )]),
            b"Action=AssumeRole&Version=2011-06-15&RoleArn=x",
        );
        assert_eq!(o.expect("classify").action.as_deref(), Some("AssumeRole"));
        let o = classify_aws_request(
            "s3",
            "bucket.s3.amazonaws.com",
            "DELETE",
            "/",
            None,
            &[],
            b"",
        );
        assert_eq!(o.expect("classify").action.as_deref(), Some("DeleteBucket"));
        let o = classify_aws_request(
            "s3",
            "s3.us-east-1.amazonaws.com",
            "DELETE",
            "/bucket",
            None,
            &[],
            b"",
        );
        assert_eq!(o.expect("classify").action.as_deref(), Some("DeleteBucket"));
        let o = classify_aws_request(
            "s3",
            "s3.us-east-1.amazonaws.com",
            "DELETE",
            "/bucket/key",
            None,
            &[],
            b"",
        );
        assert_eq!(o.expect("classify").action.as_deref(), Some("DeleteObject"));
        let o = classify_aws_request("s3", "bucket.s3.amazonaws.com", "GET", "/k", None, &[], b"");
        assert_eq!(o.expect("classify").action.as_deref(), Some("GetObject"));
        let o = classify_aws_request(
            "logs",
            "logs.us-east-1.amazonaws.com",
            "POST",
            "/service/GraniteServiceVersion20100801/operation/DeleteAlarms",
            None,
            &[],
            b"",
        );
        assert_eq!(o.expect("classify").action.as_deref(), Some("DeleteAlarms"));
        // Malformed action names are rejected, not trusted.
        let o = classify_aws_request(
            "iam",
            "iam.amazonaws.com",
            "GET",
            "/",
            Some("Action=List%20Users"),
            &[],
            b"",
        );
        assert!(o.is_err());
    }

    fn hv(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    const FORM: (&str, &str) = (
        "content-type",
        "application/x-www-form-urlencoded; charset=utf-8",
    );

    #[test]
    fn operation_selector_follows_the_service_protocol() {
        // X-Amz-Target cannot shadow an STS form Action: it is a conflict on a query service.
        assert!(
            classify_aws_request(
                "sts",
                "sts.amazonaws.com",
                "POST",
                "/",
                None,
                &hv(&[FORM, ("x-amz-target", "Foo.GetCallerIdentity")]),
                b"Action=AssumeRole",
            )
            .is_err()
        );
        // Action in both query and form, or twice, is a conflict.
        for (q, body) in [
            (Some("Action=GetCallerIdentity"), &b"Action=AssumeRole"[..]),
            (None, &b"Action=GetCallerIdentity&Action=AssumeRole"[..]),
        ] {
            assert!(
                classify_aws_request(
                    "sts",
                    "sts.amazonaws.com",
                    "POST",
                    "/",
                    q,
                    &hv(&[FORM]),
                    body
                )
                .is_err()
            );
        }
        // Encoded parameter names are decoded before comparing.
        let o = classify_aws_request(
            "sts",
            "sts.amazonaws.com",
            "POST",
            "/",
            None,
            &hv(&[FORM]),
            b"%41ction=AssumeRole",
        )
        .expect("classify");
        assert_eq!(o.action.as_deref(), Some("AssumeRole"));
        // S3 REST rules ignore X-Amz-Target and Action parameters.
        let o = classify_aws_request(
            "s3",
            "bucket.s3.us-east-1.amazonaws.com",
            "PUT",
            "/",
            Some("policy&Action=GetObject"),
            &hv(&[("x-amz-target", "S3.GetObject")]),
            b"{}",
        )
        .expect("classify");
        assert_eq!(o.action.as_deref(), Some("PutBucketPolicy"));
        // JSON services use X-Amz-Target only; two targets are a conflict.
        assert!(
            classify_aws_request(
                "dynamodb",
                "dynamodb.us-east-1.amazonaws.com",
                "POST",
                "/",
                None,
                &hv(&[
                    ("x-amz-target", "A.GetItem"),
                    ("x-amz-target", "A.DeleteTable")
                ]),
                b"{}",
            )
            .is_err()
        );
        // A scope service whose protocol differs from the endpoint's is a conflict.
        assert!(
            classify_aws_request(
                "s3",
                "iam.amazonaws.com",
                "GET",
                "/",
                Some("Action=ListUsers"),
                &[],
                b""
            )
            .is_err()
        );
    }

    #[test]
    fn credential_issuing_operations_are_hard_denied() {
        let cfg = AwsConfig::default();
        let deny = |svc: &str,
                    host: &str,
                    method: &str,
                    path: &str,
                    q: Option<&str>,
                    h: &[(&str, &str)],
                    body: &[u8]| {
            let op =
                classify_aws_request(svc, host, method, path, q, &hv(h), body).expect("classify");
            assert!(
                matches!(cfg.evaluate(&op), AwsVerdict::Deny { .. }),
                "{op:?} must be denied"
            );
        };
        deny(
            "s3express",
            "mybucket--usw2-az1--x-s3.s3express-usw2-az1.us-west-2.amazonaws.com",
            "GET",
            "/",
            Some("session"),
            &[],
            b"",
        );
        deny(
            "sts",
            "sts.us-west-2.amazonaws.com",
            "POST",
            "/",
            None,
            &[FORM],
            b"Action=GetWebIdentityToken",
        );
        deny(
            "ecr-public",
            "api.ecr-public.us-east-1.amazonaws.com",
            "POST",
            "/",
            None,
            &[(
                "x-amz-target",
                "SpencerFrontendService.GetAuthorizationToken",
            )],
            b"{}",
        );
        deny(
            "redshift-serverless",
            "redshift-serverless.us-east-1.amazonaws.com",
            "POST",
            "/",
            None,
            &[("x-amz-target", "RedshiftServerless.GetCredentials")],
            b"{}",
        );
        deny(
            "redshift",
            "redshift.us-east-1.amazonaws.com",
            "POST",
            "/",
            None,
            &[FORM],
            b"Action=GetClusterCredentialsWithIAM",
        );
        deny(
            "codeartifact",
            "codeartifact.us-east-1.amazonaws.com",
            "POST",
            "/",
            None,
            &[("x-amz-target", "CodeArtifact.GetAuthorizationToken")],
            b"",
        );
        deny(
            "cognito-identity",
            "cognito-identity.us-east-1.amazonaws.com",
            "POST",
            "/",
            None,
            &[("x-amz-target", "AWSCognitoIdentityService.GetOpenIdToken")],
            b"{}",
        );
        deny(
            "cognito-identity",
            "cognito-identity.us-east-1.amazonaws.com",
            "POST",
            "/",
            None,
            &[(
                "x-amz-target",
                "AWSCognitoIdentityService.GetCredentialsForIdentity",
            )],
            b"{}",
        );
        deny(
            "sso-oidc",
            "oidc.us-east-1.amazonaws.com",
            "POST",
            "/token",
            None,
            &[],
            b"{}",
        );
        deny(
            "awsssoportal",
            "portal.sso.us-east-1.amazonaws.com",
            "GET",
            "/federation/credentials",
            None,
            &[],
            b"",
        );
        // Unclassifiable operations on credential-issuing services.
        deny(
            "sso-oidc",
            "oidc.us-east-1.amazonaws.com",
            "POST",
            "/something/new",
            None,
            &[],
            b"{}",
        );
        deny("sts", "sts.amazonaws.com", "POST", "/", None, &[], b"");
    }

    #[test]
    fn s3_subresources_are_classified_before_allow_exemptions() {
        let cfg = AwsConfig {
            allow: vec!["s3:GetObject".to_owned(), "s3:ListBucket".to_owned()],
            escalate: vec!["s3:GetObjectAcl".to_owned()],
            ..AwsConfig::default()
        };
        let classify = |m: &str, q: &str| {
            classify_aws_request("s3", "b.s3.amazonaws.com", m, "/k", Some(q), &[], b"")
                .expect("classify")
        };
        let acl = classify("GET", "acl");
        assert_eq!(acl.action.as_deref(), Some("GetObjectAcl"));
        assert!(matches!(cfg.evaluate(&acl), AwsVerdict::Freeze { .. }));
        assert_eq!(
            classify("PUT", "tagging").action.as_deref(),
            Some("PutObjectTagging")
        );
        assert_eq!(
            classify("GET", "legal-hold&versionId=1").action.as_deref(),
            Some("GetObjectLegalHold")
        );
        // Unknown subresource-like keys: allow never exempts, deny/escalate still apply.
        let odd = classify("GET", "brand-new-subresource");
        assert!(odd.uncertain);
        assert_eq!(odd.action.as_deref(), Some("GetObject"));
        let deny_cfg = AwsConfig {
            deny: vec!["s3:GetObject".to_owned()],
            ..cfg.clone()
        };
        assert!(matches!(deny_cfg.evaluate(&odd), AwsVerdict::Deny { .. }));
        assert!(matches!(cfg.evaluate(&odd), AwsVerdict::Freeze { .. }));
        let plain = classify("GET", "versionId=3&response-content-type=x");
        assert!(!plain.uncertain);
        // Two selectors in one request are a conflict.
        assert!(
            classify_aws_request(
                "s3",
                "b.s3.amazonaws.com",
                "GET",
                "/k",
                Some("acl&tagging"),
                &[],
                b""
            )
            .is_err()
        );
    }

    #[test]
    fn vpc_endpoint_hosts_use_the_signed_scope_service() {
        let host = "vpce-0123456789abcdef0-abcd1234.ec2.us-east-1.vpce.amazonaws.com";
        assert_eq!(aws_service_from_host(host), None);
        let op = classify_aws_request(
            "ec2",
            host,
            "GET",
            "/",
            Some("Action=DescribeInstances"),
            &[],
            b"",
        )
        .expect("classify");
        assert_eq!(op.action.as_deref(), Some("DescribeInstances"));
        // Prefixed endpoints never yield the endpoint id as a service.
        let prefixed = "vpce-0abc-xyz.api.sagemaker.us-east-1.vpce.amazonaws.com";
        assert_eq!(aws_service_from_host(prefixed), None);
        let op = classify_aws_request(
            "sagemaker",
            prefixed,
            "POST",
            "/",
            None,
            &hv(&[("x-amz-target", "SageMaker.DeleteEndpoint")]),
            b"{}",
        )
        .expect("classify");
        assert_eq!(op.label(), "sagemaker:DeleteEndpoint");
    }

    #[test]
    fn unclassified_operations_always_escalate() {
        let op = classify_aws_request(
            "lambda",
            "lambda.us-east-1.amazonaws.com",
            "DELETE",
            "/2015-03-31/functions/foo",
            None,
            &[],
            b"",
        )
        .expect("classify");
        assert_eq!(op.action, None);
        assert!(matches!(
            AwsConfig::default().evaluate(&op),
            AwsVerdict::Freeze { .. }
        ));
    }

    #[test]
    fn s3_control_requests_always_escalate() {
        for host in [
            "123456789012.s3-control.us-east-1.amazonaws.com",
            "s3-control.us-east-1.amazonaws.com",
            "123456789012.s3-control.dualstack.us-east-1.amazonaws.com",
        ] {
            let op = classify_aws_request(
                "s3",
                host,
                "DELETE",
                "/v20180820/configuration/publicAccessBlock",
                None,
                &[],
                b"",
            )
            .expect("classify");
            assert!(op.uncertain, "{host}");
            assert_eq!(op.action, None, "{host}");
            assert!(
                matches!(
                    AwsConfig::default().evaluate(&op),
                    AwsVerdict::Freeze { .. }
                ),
                "{host}"
            );
        }
    }

    #[test]
    fn s3_privatelink_hosts_are_path_style() {
        let classify = |host: &str, path: &str| {
            classify_aws_request("s3", host, "DELETE", path, None, &[], b"").expect("classify")
        };
        let host = "bucket.vpce-1a2b3c4d-5e6f.s3.us-east-1.vpce.amazonaws.com";
        let op = classify(host, "/mybucket");
        assert_eq!(op.action.as_deref(), Some("DeleteBucket"));
        assert!(!op.uncertain);
        assert_eq!(
            classify(host, "/mybucket/key").action.as_deref(),
            Some("DeleteObject")
        );
        for other in [
            "accesspoint.vpce-1a2b3c4d-5e6f.s3.us-east-1.vpce.amazonaws.com",
            "control.vpce-1a2b3c4d-5e6f.s3.us-east-1.vpce.amazonaws.com",
        ] {
            let op = classify(other, "/x");
            assert!(op.uncertain, "{other}");
            assert!(matches!(
                AwsConfig::default().evaluate(&op),
                AwsVerdict::Freeze { .. }
            ));
        }
    }

    #[test]
    fn uncertain_s3_operations_always_escalate() {
        // An unknown subresource is labelled with the default action but never defers to
        // the regular policy's default allow.
        let op = classify_aws_request(
            "s3",
            "b.s3.amazonaws.com",
            "PUT",
            "/k",
            Some("annotation"),
            &[],
            b"",
        )
        .expect("classify");
        assert!(op.uncertain);
        assert!(matches!(
            AwsConfig::default().evaluate(&op),
            AwsVerdict::Freeze { .. }
        ));
    }

    #[test]
    fn s3_copy_requests_are_classified_as_copies() {
        let copy = hv(&[("x-amz-copy-source", "/other-bucket/secret.txt")]);
        let classify = |q: Option<&str>, h: &[(String, String)]| {
            classify_aws_request("s3", "b.s3.amazonaws.com", "PUT", "/k", q, h, b"")
                .expect("classify")
                .action
        };
        assert_eq!(classify(None, &copy).as_deref(), Some("CopyObject"));
        assert_eq!(
            classify(Some("partNumber=1&uploadId=u"), &copy).as_deref(),
            Some("UploadPartCopy")
        );
        assert_eq!(classify(None, &[]).as_deref(), Some("PutObject"));
    }

    #[test]
    fn json_target_must_agree_with_rpcv2_path() {
        let call = |target: &str| {
            classify_aws_request(
                "logs",
                "logs.us-east-1.amazonaws.com",
                "POST",
                "/service/Svc/operation/ListMetrics",
                None,
                &hv(&[("x-amz-target", target)]),
                b"",
            )
        };
        assert!(call("Svc.DeleteAlarms").is_err());
        assert_eq!(
            call("Svc.ListMetrics").expect("classify").action.as_deref(),
            Some("ListMetrics")
        );
    }

    #[test]
    fn codeartifact_rest_token_is_denied_and_unknown_ops_too() {
        let cfg = AwsConfig::default();
        for path in ["/v1/authorization-token", "/v1/package/versions"] {
            let op = classify_aws_request(
                "codeartifact",
                "codeartifact.us-east-1.amazonaws.com",
                "POST",
                path,
                Some("domain=d&domain-owner=1"),
                &[],
                b"",
            )
            .expect("classify");
            assert!(
                matches!(cfg.evaluate(&op), AwsVerdict::Deny { .. }),
                "{path}"
            );
        }
    }

    #[test]
    fn only_aws_service_endpoint_shapes_are_recognised() {
        for good in [
            "iam.amazonaws.com",
            "sts.amazonaws.com",
            "sts.us-west-2.amazonaws.com",
            "ec2-fips.us-gov-west-1.amazonaws.com",
            "s3.amazonaws.com",
            "s3-us-west-2.amazonaws.com",
            "bucket.s3.amazonaws.com",
            "bucket.s3.us-east-1.amazonaws.com",
            "my.bucket.name.s3.us-east-1.amazonaws.com",
            "bucket.s3.dualstack.us-east-1.amazonaws.com",
            "ap-123456789012.s3-accesspoint.us-east-1.amazonaws.com",
            "b--usw2-az1--x-s3.s3express-usw2-az1.us-west-2.amazonaws.com",
            "api.ecr-public.us-east-1.amazonaws.com",
            "portal.sso.us-east-1.amazonaws.com",
            "runtime.sagemaker.us-east-1.amazonaws.com",
            "ec2.cn-north-1.amazonaws.com.cn",
            "lambda.us-east-1.api.aws",
        ] {
            assert!(is_aws_service_endpoint(good), "{good}");
        }
        for bad in [
            "ec2-1-2-3-4.compute-1.amazonaws.com",
            "ec2-1-2-3-4.us-west-2.compute.amazonaws.com",
            "my-lb-123.us-east-1.elb.amazonaws.com",
            "bucket.s3-website-us-east-1.amazonaws.com",
            "bucket.s3-website.us-east-1.amazonaws.com",
            "abc123.execute-api.us-east-1.amazonaws.com",
            "vpce-1.sts.us-east-1.vpce.amazonaws.com",
            "mydb.abc.us-east-1.rds.amazonaws.com",
            "search-x.us-east-1.es.amazonaws.com",
            "attacker.example.com",
            "amazonaws.com",
        ] {
            assert!(!is_aws_service_endpoint(bad), "{bad}");
        }
    }

    #[test]
    fn default_policy_verdicts() {
        let cfg = AwsConfig::default();
        assert_eq!(cfg.unmatched_action, AwsUnmatchedAction::Freeze);
        assert!(matches!(
            cfg.evaluate(&op("sts", "sts.amazonaws.com", Some("AssumeRole"))),
            AwsVerdict::Deny { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("sts", "sts.amazonaws.com", Some("GetSessionToken"))),
            AwsVerdict::Deny { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("sts", "sts.amazonaws.com", None)),
            AwsVerdict::Deny { .. }
        ));
        assert_eq!(
            cfg.evaluate(&op("sts", "sts.amazonaws.com", Some("GetCallerIdentity"))),
            AwsVerdict::Defer
        );
        assert!(matches!(
            cfg.evaluate(&op(
                "sts",
                "sts.amazonaws.com",
                Some("DecodeAuthorizationMessage")
            )),
            AwsVerdict::Freeze { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("iam", "iam.amazonaws.com", Some("CreateAccessKey"))),
            AwsVerdict::Deny { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("iam", "iam.amazonaws.com", Some("CreateLoginProfile"))),
            AwsVerdict::Deny { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op(
                "sso",
                "sso.us-east-1.amazonaws.com",
                Some("ListAccounts")
            )),
            AwsVerdict::Deny { .. }
        ));
        // Read-only IAM queries are on the strict read-only allowlist.
        assert_eq!(
            cfg.evaluate(&op("iam", "iam.amazonaws.com", Some("ListUsers"))),
            AwsVerdict::Defer
        );
        // Mutating IAM actions still freeze.
        assert!(matches!(
            cfg.evaluate(&op("iam", "iam.amazonaws.com", Some("CreateUser"))),
            AwsVerdict::Freeze { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("iam", "iam.amazonaws.com", None)),
            AwsVerdict::Freeze { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("s3", "b.s3.amazonaws.com", Some("DeleteBucket"))),
            AwsVerdict::Freeze { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op(
                "ec2",
                "ec2.us-east-1.amazonaws.com",
                Some("TerminateInstances")
            )),
            AwsVerdict::Freeze { .. }
        ));
        assert_eq!(
            cfg.evaluate(&op("s3", "b.s3.amazonaws.com", Some("GetObject"))),
            AwsVerdict::Defer
        );
        assert!(matches!(
            cfg.evaluate(&op("lambda", "lambda.us-east-1.amazonaws.com", None)),
            AwsVerdict::Freeze { .. }
        ));
        // A lying scope service cannot dodge the host-derived classification.
        assert!(matches!(
            cfg.evaluate(&op("s3", "iam.amazonaws.com", Some("ListUsers"))),
            AwsVerdict::Freeze { .. }
        ));
    }

    #[test]
    fn finding_18_aws_allowlist_freezes_all_bypasses() {
        let cfg = AwsConfig::default();

        // Explicit read-only allowlisted actions defer cleanly.
        for (svc, host, action) in [
            ("sts", "sts.amazonaws.com", "GetCallerIdentity"),
            ("s3", "b.s3.amazonaws.com", "GetObject"),
            ("s3", "b.s3.amazonaws.com", "HeadObject"),
            ("s3", "b.s3.amazonaws.com", "ListBucket"),
            ("s3", "s3.amazonaws.com", "ListAllMyBuckets"),
            ("s3", "b.s3.amazonaws.com", "GetBucketLocation"),
            ("s3", "b.s3.amazonaws.com", "HeadBucket"),
            ("ec2", "ec2.us-east-1.amazonaws.com", "DescribeInstances"),
            ("rds", "rds.us-east-1.amazonaws.com", "DescribeDBInstances"),
            ("ecs", "ecs.us-east-1.amazonaws.com", "ListClusters"),
            ("eks", "eks.us-east-1.amazonaws.com", "DescribeCluster"),
            ("iam", "iam.amazonaws.com", "GetRole"),
            ("logs", "logs.us-east-1.amazonaws.com", "FilterLogEvents"),
            (
                "lambda",
                "lambda.us-east-1.amazonaws.com",
                "GetFunctionConfiguration",
            ),
            ("dynamodb", "dynamodb.us-east-1.amazonaws.com", "GetItem"),
            (
                "cloudformation",
                "cloudformation.us-east-1.amazonaws.com",
                "ListStacks",
            ),
            (
                "cloudformation",
                "cloudformation.us-east-1.amazonaws.com",
                "DescribeStackEvents",
            ),
            (
                "cloudwatch",
                "cloudwatch.us-east-1.amazonaws.com",
                "DescribeAlarms",
            ),
        ] {
            assert_eq!(
                cfg.evaluate(&op(svc, host, Some(action))),
                AwsVerdict::Defer,
                "{svc}:{action} should be allowed"
            );
        }

        // Every Finding 18 secret-reading, RCE/persistence, tamper, deletion, and compute
        // mutation action MUST freeze (never defer).
        for (svc, host, action) in [
            ("ssm", "ssm.us-east-1.amazonaws.com", "GetParameter"),
            ("ssm", "ssm.us-east-1.amazonaws.com", "GetParameters"),
            ("ssm", "ssm.us-east-1.amazonaws.com", "GetParametersByPath"),
            (
                "secretsmanager",
                "secretsmanager.us-east-1.amazonaws.com",
                "BatchGetSecretValue",
            ),
            (
                "secretsmanager",
                "secretsmanager.us-east-1.amazonaws.com",
                "GetSecretValue",
            ),
            ("kms", "kms.us-east-1.amazonaws.com", "Decrypt"),
            ("ec2", "ec2.us-east-1.amazonaws.com", "GetPasswordData"),
            ("ssm", "ssm.us-east-1.amazonaws.com", "SendCommand"),
            ("ssm", "ssm.us-east-1.amazonaws.com", "StartSession"),
            (
                "ec2-instance-connect",
                "ec2-instance-connect.us-east-1.amazonaws.com",
                "SendSSHPublicKey",
            ),
            (
                "lambda",
                "lambda.us-east-1.amazonaws.com",
                "UpdateFunctionCode",
            ),
            ("eks", "eks.us-east-1.amazonaws.com", "CreateAccessEntry"),
            ("rds", "rds.us-east-1.amazonaws.com", "ModifyDBInstance"),
            (
                "cloudtrail",
                "cloudtrail.us-east-1.amazonaws.com",
                "StopLogging",
            ),
            (
                "cloudtrail",
                "cloudtrail.us-east-1.amazonaws.com",
                "DeleteTrail",
            ),
            (
                "guardduty",
                "guardduty.us-east-1.amazonaws.com",
                "DeleteDetector",
            ),
            ("logs", "logs.us-east-1.amazonaws.com", "DeleteLogGroup"),
            ("s3", "b.s3.amazonaws.com", "DeleteObject"),
            ("s3", "b.s3.amazonaws.com", "PutLifecycleConfiguration"),
            ("s3", "b.s3.amazonaws.com", "PutBucketVersioning"),
            ("dynamodb", "dynamodb.us-east-1.amazonaws.com", "DeleteItem"),
            (
                "backup",
                "backup.us-east-1.amazonaws.com",
                "DeleteRecoveryPoint",
            ),
            ("ec2", "ec2.us-east-1.amazonaws.com", "RunInstances"),
            (
                "cloudformation",
                "cloudformation.us-east-1.amazonaws.com",
                "DescribeStacks",
            ),
        ] {
            let verdict = cfg.evaluate(&op(svc, host, Some(action)));
            assert!(
                matches!(verdict, AwsVerdict::Freeze { .. }),
                "{svc}:{action} must freeze, got {verdict:?}"
            );
        }

        // REST-protocol services must never trust a spoofed X-Amz-Target header.
        let spoofed_lambda = classify_aws_request(
            "lambda",
            "lambda.us-east-1.amazonaws.com",
            "DELETE",
            "/2015-03-31/functions/prod",
            None,
            &hv(&[("x-amz-target", "AWSLambda.ListFunctions")]),
            b"",
        )
        .expect("classify");
        assert_eq!(spoofed_lambda.action, None);
        assert!(matches!(
            cfg.evaluate(&spoofed_lambda),
            AwsVerdict::Freeze { .. }
        ));

        // Legitimate read-only Lambda REST paths still classify and defer.
        let list_fns = classify_aws_request(
            "lambda",
            "lambda.us-east-1.amazonaws.com",
            "GET",
            "/2015-03-31/functions",
            None,
            &[],
            b"",
        )
        .expect("classify");
        assert_eq!(list_fns.action.as_deref(), Some("ListFunctions"));
        assert_eq!(cfg.evaluate(&list_fns), AwsVerdict::Defer);

        let get_cfg = classify_aws_request(
            "lambda",
            "lambda.us-east-1.amazonaws.com",
            "GET",
            "/2015-03-31/functions/my-fn/configuration",
            None,
            &[],
            b"",
        )
        .expect("classify");
        assert_eq!(get_cfg.action.as_deref(), Some("GetFunctionConfiguration"));
        assert_eq!(cfg.evaluate(&get_cfg), AwsVerdict::Defer);
    }

    #[test]
    fn credential_returning_actions_cannot_be_unblocked() {
        let cfg = AwsConfig {
            escalate: Vec::new(),
            ..AwsConfig::default()
        };
        assert!(matches!(
            cfg.evaluate(&op(
                "sts",
                "sts.amazonaws.com",
                Some("AssumeRoleWithWebIdentity")
            )),
            AwsVerdict::Deny { .. }
        ));
    }

    #[test]
    fn allowed_services_and_deny_lists() {
        let cfg = AwsConfig {
            allowed_services: vec!["s3".to_owned()],
            deny: vec!["s3:PutObject".to_owned()],
            ..AwsConfig::default()
        };
        assert!(matches!(
            cfg.evaluate(&op(
                "dynamodb",
                "dynamodb.us-east-1.amazonaws.com",
                Some("GetItem")
            )),
            AwsVerdict::Deny { .. }
        ));
        assert!(matches!(
            cfg.evaluate(&op("s3", "b.s3.amazonaws.com", Some("PutObject"))),
            AwsVerdict::Deny { .. }
        ));
        assert_eq!(
            cfg.evaluate(&op("s3", "b.s3.amazonaws.com", Some("GetObject"))),
            AwsVerdict::Defer
        );
    }

    #[test]
    fn config_validation() {
        assert!(AwsConfig::default().validate().is_ok());
        for bad in [
            AwsConfig {
                credentials: "AWS".to_owned(),
                ..AwsConfig::default()
            },
            AwsConfig {
                escalate: vec!["iam".to_owned()],
                ..AwsConfig::default()
            },
            AwsConfig {
                deny: vec!["IAM:x".to_owned()],
                ..AwsConfig::default()
            },
            AwsConfig {
                deny: vec!["iam:a b".to_owned()],
                ..AwsConfig::default()
            },
            AwsConfig {
                allowed_services: vec!["s*".to_owned()],
                ..AwsConfig::default()
            },
            AwsConfig {
                extra_hosts: vec!["*.local".to_owned()],
                ..AwsConfig::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match("*", ""));
        assert!(glob_match("Delete*", "deletetable"));
        assert!(glob_match("AssumeRole*", "AssumeRoleWithSAML"));
        assert!(!glob_match("AssumeRole*", "GetCallerIdentity"));
        assert!(glob_match("*Bucket*", "PutBucketPolicy"));
        assert!(!glob_match("a", ""));
    }

    #[test]
    fn parses_credentials_without_leaking() {
        let c =
            parse_aws_credentials("AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
                .expect("colon form");
        assert_eq!(c.access_key_id.expose(), "AKIAIOSFODNN7EXAMPLE");
        assert!(c.session_token.is_none());
        let c = parse_aws_credentials(
            r#"{"AccessKeyId":"ASIAIOSFODNN7EXAMPLE","SecretAccessKey":"abc/def+ghi","SessionToken":"tok=="}"#,
        )
        .expect("json form");
        assert_eq!(
            c.session_token.as_ref().map(SecretValue::expose),
            Some("tok==")
        );
        for bad in [
            "",
            "AKIAIOSFODNN7EXAMPLE",
            "short:secret",
            "AKIAIOSFODNN7EXAMPLE:",
            "AKIAIOSFODNN7EXAMPLE:a b",
            "AKIAIOSFODNN7EXAMPLE:s:t:u",
            "{\"access_key_id\":\"AKIAIOSFODNN7EXAMPLE\"}",
            "{not json",
        ] {
            let err = parse_aws_credentials(bad).expect_err(bad);
            assert!(!err.to_string().contains("EXAMPLE"), "{err}");
        }
    }

    #[test]
    fn ghost_credentials_are_valid_and_distinct() {
        let a = ghost_access_key_id_for("HYP_GHOST_AWS");
        assert_eq!(a, ghost_access_key_id_for("HYP_GHOST_AWS"));
        assert_ne!(a, ghost_access_key_id_for("HYP_GHOST_AWS_PROD"));
        assert!(is_valid_access_key_id(&a));
        assert_eq!(a.len(), 20);
        let s1 = generate_ghost_secret_access_key();
        let s2 = generate_ghost_secret_access_key();
        assert_eq!(s1.len(), 40);
        assert_ne!(*s1, *s2);
    }

    #[test]
    fn aws_table_parses_from_policy_toml_and_rejects_bad_entries() {
        let engine = crate::policy::PolicyEngine::from_toml(
            r#"
            version = 1
            [aws]
            enabled = true
            credentials = "HYP_GHOST_AWS_PROD"
            allowed_services = ["s3", "sts"]
            escalate = ["s3:Delete*"]
            deny = ["s3:PutBucketPolicy"]
            extra_hosts = ["localhost"]
            "#,
        )
        .expect("valid [aws]");
        assert!(engine.aws().enabled);
        assert_eq!(engine.aws().credentials, "HYP_GHOST_AWS_PROD");
        // Defaults when the table is absent: opt-in off, default escalations present.
        let default = crate::policy::PolicyEngine::from_toml("version = 1").expect("default");
        assert!(!default.aws().enabled);
        assert!(default.aws().escalate.iter().any(|p| p == "iam:*"));
        for bad in [
            "version = 1\n[aws]\nunknown = 1",
            "version = 1\n[aws]\nescalate = [\"iam\"]",
            "version = 1\n[aws]\ncredentials = \"AWS\"",
        ] {
            assert!(
                crate::policy::PolicyEngine::from_toml(bad).is_err(),
                "{bad}"
            );
        }
    }

    proptest! {
        #[test]
        fn credential_parser_never_panics(s in ".{0,300}") {
            let _ = parse_aws_credentials(&s);
        }

        #[test]
        fn classifier_never_panics(
            path in "[ -~]{0,120}",
            query in "[ -~]{0,120}",
            target in "[ -~]{0,60}",
            body in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            let headers = vec![
                ("x-amz-target".to_owned(), target),
                ("content-type".to_owned(), "application/x-www-form-urlencoded".to_owned()),
            ];
            let op = classify_aws_request("s3", "b.s3.amazonaws.com", "DELETE", &path, Some(&query), &headers, &body);
            if let Ok(op) = op { let _ = AwsConfig::default().evaluate(&op); }
        }

        #[test]
        fn glob_star_matches_everything(s in "[a-zA-Z0-9]{0,40}") {
            prop_assert!(glob_match("*", &s));
            prop_assert!(glob_match(&s, &s));
        }
    }
}
