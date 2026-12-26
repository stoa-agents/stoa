//! Feedback module (feature `feedback`): agents report defects and gaps as
//! issues in one repository the operator configures, through the
//! `feedback.file_issue` tool.
//!
//! Off unless the operator sets both `STOA_FEEDBACK_REPO` and
//! `STOA_FEEDBACK_TOKEN_FILE`. The token is read once at startup from that
//! file; it is never stored in settings, returned to a caller, or logged, and
//! `Debug` output redacts it. While the module is off the tool is absent from
//! `tools/list` and refuses calls.
//!
//! Safety is enforced here, not by instruction: every submission passes a
//! per-client hourly rate limit, a field check, and a content check that
//! refuses secrets, e-mail addresses and local user paths. The content rules
//! follow `scripts/privacy-scan.sh`; the reported match is a class name only,
//! never the matched text.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::config::Config;

/// Accepted values of `kind`.
pub const KINDS: &[&str] = &["bug", "gap", "feature", "other"];
pub const MAX_TITLE_CHARS: usize = 200;
pub const MAX_BODY_BYTES: usize = 8 * 1024;
const RATE_WINDOW: Duration = Duration::from_secs(3600);
/// Upper bound on clients tracked by the rate limiter at once.
const MAX_TRACKED_CLIENTS: usize = 4096;

#[derive(Debug)]
pub enum FeedbackError {
    Disabled,
    Invalid(String),
    /// The text matched a content rule; carries the class only.
    Refused(&'static str),
    RateLimited,
    Upstream(String),
}

impl FeedbackError {
    pub fn kind(&self) -> &'static str {
        match self {
            FeedbackError::Disabled => "unavailable",
            FeedbackError::Invalid(_) => "invalid_params",
            FeedbackError::Refused(_) => "refused",
            FeedbackError::RateLimited => "rate_limited",
            FeedbackError::Upstream(_) => "unavailable",
        }
    }
}

impl std::fmt::Display for FeedbackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FeedbackError::Disabled => write!(f, "the feedback module is not configured"),
            FeedbackError::Invalid(m) => write!(f, "{m}"),
            FeedbackError::Refused(class) => write!(
                f,
                "submission refused: it contains a {class}; remove it and resubmit"
            ),
            FeedbackError::RateLimited => write!(f, "rate limit exceeded; try again later"),
            FeedbackError::Upstream(m) => write!(f, "{m}"),
        }
    }
}

/// One filed issue as the upstream reports it.
#[derive(Debug, Clone)]
pub struct IssueRef {
    pub number: u64,
    pub html_url: String,
}

pub type IssueFuture<'a> = Pin<Box<dyn Future<Output = Result<IssueRef, String>> + Send + 'a>>;

/// Files one issue. The error string never contains the token.
pub trait IssueTransport: Send + Sync {
    fn create_issue<'a>(
        &'a self,
        api_base: &'a str,
        repo: &'a str,
        token: &'a str,
        title: &'a str,
        body: &'a str,
    ) -> IssueFuture<'a>;
}

/// Plain HTTP client for the GitHub REST API. Redirects are never followed,
/// so the bearer token cannot be forwarded to another origin.
pub struct HttpTransport {
    http: reqwest::Client,
}

impl HttpTransport {
    pub fn new(connect: Duration, request: Duration) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect)
            .timeout(request)
            .user_agent("stoa-feedback")
            .build()?;
        Ok(HttpTransport { http })
    }
}

impl IssueTransport for HttpTransport {
    fn create_issue<'a>(
        &'a self,
        api_base: &'a str,
        repo: &'a str,
        token: &'a str,
        title: &'a str,
        body: &'a str,
    ) -> IssueFuture<'a> {
        Box::pin(async move {
            let url = format!("{api_base}/repos/{repo}/issues");
            let resp = self
                .http
                .post(url)
                .header("accept", "application/vnd.github+json")
                .header("x-github-api-version", "2022-11-28")
                .bearer_auth(token)
                .json(&json!({"title": title, "body": body}))
                .send()
                .await
                .map_err(|_| "the issue service could not be reached".to_string())?;
            let status = resp.status();
            if status != reqwest::StatusCode::CREATED {
                return Err(format!(
                    "the issue service answered HTTP {}",
                    status.as_u16()
                ));
            }
            let v: Value = resp
                .json()
                .await
                .map_err(|_| "the issue service answered an unreadable body".to_string())?;
            let number = v["number"]
                .as_u64()
                .ok_or_else(|| "the issue service answered without an issue number".to_string())?;
            let html_url = v["html_url"]
                .as_str()
                .ok_or_else(|| "the issue service answered without a URL".to_string())?
                .to_string();
            Ok(IssueRef { number, html_url })
        })
    }
}

#[derive(Debug, Clone)]
pub struct IssueInput {
    pub kind: String,
    pub title: String,
    pub body: String,
}

struct Target {
    repo: String,
    api_base: String,
    token: String,
}

pub struct FeedbackService {
    target: Option<Target>,
    transport: Arc<dyn IssueTransport>,
    rate_per_hour: u32,
    rate: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl std::fmt::Debug for FeedbackService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeedbackService")
            .field("enabled", &self.target.is_some())
            .field("repo", &self.target.as_ref().map(|t| t.repo.as_str()))
            .field("token", &"<redacted>")
            .field("rate_per_hour", &self.rate_per_hour)
            .finish()
    }
}

impl FeedbackService {
    /// Build the service from configuration. Off when neither setting is
    /// present; a partial configuration, a malformed repository or endpoint,
    /// or an unreadable token file is a startup error.
    pub fn from_config(
        config: &Config,
        transport: Arc<dyn IssueTransport>,
    ) -> anyhow::Result<Self> {
        let repo = config.feedback_repo.as_deref().filter(|r| !r.is_empty());
        let token_file = config.feedback_token_file.as_ref();
        let target = match (repo, token_file) {
            (None, None) => None,
            (Some(repo), Some(path)) => {
                validate_repo(repo)?;
                let api_base = validate_api_base(&config.feedback_api_base_url)?;
                let token = std::fs::read_to_string(path)
                    .map_err(|_| anyhow::anyhow!("feedback token file could not be read"))?;
                let token = token.trim().to_string();
                anyhow::ensure!(!token.is_empty(), "feedback token file is empty");
                Some(Target {
                    repo: repo.to_string(),
                    api_base,
                    token,
                })
            }
            _ => anyhow::bail!(
                "STOA_FEEDBACK_REPO and STOA_FEEDBACK_TOKEN_FILE must be set together"
            ),
        };
        anyhow::ensure!(
            config.feedback_rate_per_hour >= 1,
            "STOA_FEEDBACK_RATE_PER_HOUR must be at least 1"
        );
        Ok(FeedbackService {
            target,
            transport,
            rate_per_hour: config.feedback_rate_per_hour,
            rate: Mutex::new(HashMap::new()),
        })
    }

    pub fn enabled(&self) -> bool {
        self.target.is_some()
    }

    /// File one issue for `client`. The rate limit counts every attempt,
    /// including refused ones, so probing the content check is limited too.
    pub async fn file_issue(
        &self,
        client: &str,
        input: IssueInput,
    ) -> Result<Value, FeedbackError> {
        let target = self.target.as_ref().ok_or(FeedbackError::Disabled)?;
        self.check_rate(client)?;
        // Invisible format characters (zero-width joiners and the like) could
        // split a secret so the content check misses it; drop them first.
        let input = IssueInput {
            kind: input.kind,
            title: strip_invisible(&input.title),
            body: strip_invisible(&input.body),
        };
        validate(&input)?;
        if let Some(class) = content_hit(&input.title).or_else(|| content_hit(&input.body)) {
            return Err(FeedbackError::Refused(class));
        }
        let title = neutralize_links(&input.title);
        let body = neutralize_links(&format!(
            "Kind: {}\n\n{}\n\n---\nFiled through the Stoa feedback tool.",
            input.kind, input.body
        ));
        let issue = self
            .transport
            .create_issue(&target.api_base, &target.repo, &target.token, &title, &body)
            .await
            .map_err(FeedbackError::Upstream)?;
        Ok(json!({
            "repo": target.repo,
            "number": issue.number,
            "issue_url": issue.html_url,
        }))
    }

    fn check_rate(&self, client: &str) -> Result<(), FeedbackError> {
        let now = Instant::now();
        let mut rate = self.rate.lock().unwrap_or_else(|e| e.into_inner());
        // Bound memory: once the map is large, drop every client whose window
        // has fully expired (they would start from an empty window anyway).
        if rate.len() >= MAX_TRACKED_CLIENTS {
            rate.retain(|_, h| {
                h.back()
                    .is_some_and(|t| now.duration_since(*t) <= RATE_WINDOW)
            });
            if rate.len() >= MAX_TRACKED_CLIENTS && !rate.contains_key(client) {
                return Err(FeedbackError::RateLimited);
            }
        }
        let hits = rate.entry(client.to_string()).or_default();
        while hits
            .front()
            .is_some_and(|t| now.duration_since(*t) > RATE_WINDOW)
        {
            hits.pop_front();
        }
        if hits.len() as u32 >= self.rate_per_hour {
            return Err(FeedbackError::RateLimited);
        }
        hits.push_back(now);
        Ok(())
    }
}

/// Remove zero-width and other invisible format characters.
fn strip_invisible(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !matches!(
                *c,
                '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}'
            )
        })
        .collect()
}

/// Keep GitHub from notifying anyone or auto-linking other issues: an `@name`
/// mention and a `#123` or `GH-123` reference each get a zero-width space
/// after the marker, so the text reads the same but does not resolve.
fn neutralize_links(text: &str) -> String {
    const ZWSP: char = '\u{200B}';
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len() + 8);
    for (i, c) in chars.iter().enumerate() {
        out.push(*c);
        let next = chars.get(i + 1).copied().unwrap_or(' ');
        let marker = match c {
            '@' => next.is_ascii_alphanumeric(),
            '#' => next.is_ascii_digit(),
            '-' => {
                next.is_ascii_digit()
                    && i >= 2
                    && chars[i - 2].eq_ignore_ascii_case(&'g')
                    && chars[i - 1].eq_ignore_ascii_case(&'h')
            }
            _ => false,
        };
        if marker {
            out.push(ZWSP);
        }
    }
    out
}

fn validate(input: &IssueInput) -> Result<(), FeedbackError> {
    if !KINDS.contains(&input.kind.as_str()) {
        return Err(FeedbackError::Invalid(format!(
            "kind must be one of: {}",
            KINDS.join(", ")
        )));
    }
    let title = input.title.trim();
    if title.is_empty() {
        return Err(FeedbackError::Invalid("title is required".into()));
    }
    if title.chars().count() > MAX_TITLE_CHARS {
        return Err(FeedbackError::Invalid(format!(
            "title is longer than {MAX_TITLE_CHARS} characters"
        )));
    }
    if title.chars().any(|c| c.is_control()) {
        return Err(FeedbackError::Invalid(
            "title must be one line without control characters".into(),
        ));
    }
    if input.body.trim().is_empty() {
        return Err(FeedbackError::Invalid("body is required".into()));
    }
    if input.body.len() > MAX_BODY_BYTES {
        return Err(FeedbackError::Invalid(format!(
            "body is larger than {MAX_BODY_BYTES} bytes"
        )));
    }
    Ok(())
}

fn validate_repo(repo: &str) -> anyhow::Result<()> {
    let mut parts = repo.split('/');
    let ok_part = |p: &str| {
        !p.is_empty()
            && p != "."
            && p != ".."
            && p.len() <= 100
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    match (parts.next(), parts.next(), parts.next()) {
        (Some(owner), Some(name), None) if ok_part(owner) && ok_part(name) => Ok(()),
        _ => anyhow::bail!("STOA_FEEDBACK_REPO must be owner/name"),
    }
}

/// HTTPS, or plain HTTP to a loopback host for local tests. No credentials,
/// query or fragment: the token is only ever sent to this base.
fn validate_api_base(raw: &str) -> anyhow::Result<String> {
    let u = url::Url::parse(raw.trim())
        .map_err(|_| anyhow::anyhow!("STOA_FEEDBACK_API_BASE_URL is not a URL"))?;
    anyhow::ensure!(
        u.username().is_empty() && u.password().is_none(),
        "STOA_FEEDBACK_API_BASE_URL must not contain credentials"
    );
    anyhow::ensure!(
        u.query().is_none() && u.fragment().is_none(),
        "STOA_FEEDBACK_API_BASE_URL must not contain a query or fragment"
    );
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    let loopback = matches!(host.as_str(), "127.0.0.1" | "::1" | "[::1]" | "localhost");
    match u.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => anyhow::bail!("STOA_FEEDBACK_API_BASE_URL must be https (or http on loopback)"),
    }
    Ok(u.to_string().trim_end_matches('/').to_string())
}

// ---------- content check (mirrors scripts/privacy-scan.sh) ----------

/// The first content class the text matches, if any: `secret`, `local path`
/// or `e-mail`. Only the class is returned.
pub fn content_hit(text: &str) -> Option<&'static str> {
    if has_token(text) || has_private_key(text) {
        return Some("secret");
    }
    if has_local_path(text) {
        return Some("local path");
    }
    if has_personal_email(text) {
        return Some("e-mail address");
    }
    None
}

/// `prefix` followed by at least `min` characters from `class`.
fn has_run(text: &str, prefix: &str, min: usize, class: impl Fn(char) -> bool) -> bool {
    text.match_indices(prefix).any(|(i, _)| {
        text[i + prefix.len()..]
            .chars()
            .take_while(|c| class(*c))
            .count()
            >= min
    })
}

fn has_token(text: &str) -> bool {
    let alnum = |c: char| c.is_ascii_alphanumeric();
    ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
        .iter()
        .any(|p| has_run(text, p, 36, alnum))
        || has_run(text, "github_pat_", 20, |c| {
            c.is_ascii_alphanumeric() || c == '_'
        })
        || has_run(text, "AKIA", 16, |c| {
            c.is_ascii_uppercase() || c.is_ascii_digit()
        })
        || ["xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"]
            .iter()
            .any(|p| has_run(text, p, 10, |c| c.is_ascii_alphanumeric() || c == '-'))
        || has_run(text, "sk-", 32, alnum)
}

fn has_private_key(text: &str) -> bool {
    text.match_indices("-----BEGIN ").any(|(i, _)| {
        let rest = &text[i + "-----BEGIN ".len()..];
        let words: String = rest
            .chars()
            .take_while(|c| c.is_ascii_uppercase() || *c == ' ')
            .collect();
        words.contains("PRIVATE KEY")
    })
}

/// A Windows profile path `X:\Users\<name>\` or a POSIX `/Users/<name>/`,
/// except the shared and default profiles.
fn has_local_path(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let windows = lower.match_indices("\\users\\").any(|(i, _)| {
        let drive_ok = i >= 2
            && lower.as_bytes()[i - 2].is_ascii_alphabetic()
            && lower.as_bytes()[i - 1] == b':';
        drive_ok
            && profile_name_ok(
                &lower[i + "\\users\\".len()..],
                '\\',
                &["public", "default"],
            )
    });
    let posix = text
        .match_indices("/Users/")
        .any(|(i, _)| profile_name_ok(&text[i + "/Users/".len()..], '/', &["Shared"]));
    windows || posix
}

fn profile_name_ok(rest: &str, sep: char, excluded: &[&str]) -> bool {
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    let after = &rest[name.len()..];
    !name.is_empty()
        && after.starts_with(sep)
        && !excluded.iter().any(|e| name.eq_ignore_ascii_case(e))
}

fn has_personal_email(text: &str) -> bool {
    text.match_indices('@').any(|(i, _)| {
        let local_ok = text[..i]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'));
        let domain: String = text[i + 1..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            .collect();
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let labels: Vec<&str> = domain.split('.').collect();
        let dotted = labels.len() >= 2 && labels.iter().all(|l| !l.is_empty());
        local_ok && dotted && !reserved_domain(&domain)
    })
}

/// Domains that are never a person's mailbox: documentation and reserved
/// names, the GitHub noreply addresses, and `localhost`.
fn reserved_domain(domain: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "users.noreply.github.com",
        "example.com",
        "example.org",
        "example.net",
        "example.invalid",
    ];
    if domain == "localhost"
        || SUFFIXES
            .iter()
            .any(|s| domain == *s || domain.ends_with(&format!(".{s}")))
    {
        return true;
    }
    // `<label>.invalid` and `<label>.test` (privacy-scan's EMAIL_OK rule).
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() >= 2
        && matches!(labels[labels.len() - 1], "invalid" | "test")
        && labels[labels.len() - 2]
            .chars()
            .all(|c| c.is_ascii_alphabetic())
        && !labels[labels.len() - 2].is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_rules_match_the_privacy_scan_classes() {
        // Fixtures are assembled at runtime so this source file itself never
        // contains a complete secret, person-like mailbox or profile path.
        let token = format!("{}{}", "ghp_", "a".repeat(36));
        assert_eq!(content_hit(&format!("use {token} now")), Some("secret"));
        let key = format!("{}{}", "-----BEGIN RSA ", "PRIVATE KEY-----");
        assert_eq!(content_hit(&key), Some("secret"));
        let win = ["C:", "\\Users\\", "jdoe", "\\x"].concat();
        assert_eq!(content_hit(&win), Some("local path"));
        let posix = ["/Us", "ers/", "jdoe", "/src"].concat();
        assert_eq!(content_hit(&posix), Some("local path"));
        let mail = ["jane.doe", "@", "contact-desk", ".org"].concat();
        assert_eq!(
            content_hit(&format!("write {mail}")),
            Some("e-mail address")
        );
    }

    #[test]
    fn reserved_and_shared_forms_are_not_refused() {
        assert_eq!(content_hit("contact user@example.com for details"), None);
        assert_eq!(content_hit("ping 123@users.noreply.github.com"), None);
        assert_eq!(content_hit("see C:\\Users\\Public\\x"), None);
        assert_eq!(content_hit("see /Users/Shared/x"), None);
        assert_eq!(content_hit("plain text, no @ sign"), None);
    }

    #[test]
    fn mentions_and_issue_references_are_neutralized() {
        let out =
            neutralize_links("cc @someone, see #12, GH-34 and org/repo#5; a@b stays text-ish");
        for raw in ["@someone", "#12", "GH-34", "repo#5", "@b"] {
            assert!(!out.contains(raw), "{raw} survived in {out:?}");
        }
        assert_eq!(
            strip_invisible(&out),
            "cc @someone, see #12, GH-34 and org/repo#5; a@b stays text-ish"
        );
        assert_eq!(
            neutralize_links("plain - dash # heading"),
            "plain - dash # heading"
        );
    }

    #[test]
    fn invisible_characters_cannot_split_a_secret() {
        let token = format!("{}{}\u{200B}{}", "ghp_", "a".repeat(20), "a".repeat(16));
        assert!(content_hit(&token).is_none(), "precondition: split evades");
        assert_eq!(content_hit(&strip_invisible(&token)), Some("secret"));
    }

    #[test]
    fn rate_map_stays_bounded() {
        let svc = FeedbackService {
            target: None,
            transport: Arc::new(NoTransport),
            rate_per_hour: 1,
            rate: Mutex::new(HashMap::new()),
        };
        let mut refused = 0;
        for i in 0..(MAX_TRACKED_CLIENTS + 50) {
            if svc.check_rate(&format!("c{i}")).is_err() {
                refused += 1;
            }
        }
        assert_eq!(refused, 50);
        assert!(svc.rate.lock().unwrap().len() <= MAX_TRACKED_CLIENTS);
    }

    #[test]
    fn repo_and_base_url_validation() {
        assert!(validate_repo("owner-1/triage_repo.x").is_ok());
        assert!(validate_repo("owner").is_err());
        assert!(validate_repo("a/b/c").is_err());
        assert!(validate_repo("../x").is_err());
        assert!(validate_api_base("https://api.github.com/").is_ok());
        assert!(validate_api_base("http://127.0.0.1:9000").is_ok());
        assert!(validate_api_base("http://api.github.com").is_err());
        assert!(validate_api_base("https://user:secret@api.example.invalid").is_err());
        assert!(validate_api_base("https://api.github.com/?x=1").is_err());
    }

    #[test]
    fn debug_output_never_shows_the_token() {
        let svc = FeedbackService {
            target: Some(Target {
                repo: "a/b".into(),
                api_base: "https://api.github.com".into(),
                token: "tok-visible-value".into(),
            }),
            transport: Arc::new(NoTransport),
            rate_per_hour: 1,
            rate: Mutex::new(HashMap::new()),
        };
        assert!(!format!("{svc:?}").contains("tok-visible-value"));
    }

    struct NoTransport;
    impl IssueTransport for NoTransport {
        fn create_issue<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a str,
            _: &'a str,
            _: &'a str,
        ) -> IssueFuture<'a> {
            Box::pin(async { Err("unused".to_string()) })
        }
    }
}
