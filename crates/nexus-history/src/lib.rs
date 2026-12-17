use regex::Regex;
use std::sync::OnceLock;

struct RedactionRule {
    regex: Regex,
    replacement: &'static str,
}

fn rules() -> &'static Vec<RedactionRule> {
    static RULES: OnceLock<Vec<RedactionRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            // Authorization: Bearer <token> or Basic <token>
            RedactionRule {
                regex: Regex::new(r"(?i)(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)[^\s\x22\x27]+")
                    .expect("valid regex"),
                replacement: "${1}[REDACTED]",
            },
            // URL embedded credentials: https://user:pass@host
            RedactionRule {
                regex: Regex::new(r"(https?://[^:/\s]+:)[^@\s]+(@)")
                    .expect("valid regex"),
                replacement: "${1}[REDACTED]${2}",
            },
            // CLI flags --password=..., --token=..., --api-key=..., --secret=...
            RedactionRule {
                regex: Regex::new(
                    r"(?i)(--?(?:password|passwd|pwd|token|api[-_]?key|secret|auth|key)\s*[=:]\s*)(\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^\s]+)",
                )
                .expect("valid regex"),
                replacement: "${1}[REDACTED]",
            },
            // CLI flags separated by space: --password secret, --token abc, --api-key xyz
            RedactionRule {
                regex: Regex::new(
                    r"(?i)(--(?:password|passwd|token|api[-_]?key|secret)\s+)([^\s\x22\x27][^\s]*|\x22[^\x22]*\x22|\x27[^\x27]*\x27)",
                )
                .expect("valid regex"),
                replacement: "${1}[REDACTED]",
            },
            // Environment assignments like PASSWORD=..., API_KEY=..., GITHUB_TOKEN=...
            RedactionRule {
                regex: Regex::new(
                    r"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|ACCESS_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*)(\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^\s;]+)",
                )
                .expect("valid regex"),
                replacement: "${1}[REDACTED]",
            },
            // Common token prefixes (GitHub, OpenAI-like sk-, Google AIza)
            RedactionRule {
                regex: Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}\b")
                    .expect("valid regex"),
                replacement: "[REDACTED_GH_TOKEN]",
            },
            RedactionRule {
                regex: Regex::new(r"\bAIza[0-9A-Za-z\-_]{20,}\b").expect("valid regex"),
                replacement: "[REDACTED_API_KEY]",
            },
            RedactionRule {
                regex: Regex::new(r"\bsk-[A-Za-z0-9\-_]{16,}\b").expect("valid regex"),
                replacement: "[REDACTED_API_KEY]",
            },
        ]
    })
}

/// Redacts likely credentials, bearer tokens, API keys, and URL passwords before
/// storing commands, logs, or transcripts locally.
pub fn redact_secrets(input: &str) -> String {
    let mut current = input.to_string();
    for rule in rules() {
        current = rule
            .regex
            .replace_all(&current, rule.replacement)
            .into_owned();
    }
    current
}

/// Strips ANSI CSI/OSC control sequences for clean readable log and transcript storage.
pub fn strip_ansi(input: &str) -> String {
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    let re = ANSI_RE.get_or_init(|| {
        Regex::new(r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-9;?]*[ -/]*[@-~]|[@-Z\\-_])")
            .expect("valid ansi regex")
    });
    re.replace_all(input, "").into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_common_cli_and_env_secrets() {
        let raw = "curl -H \"Authorization: Bearer mysecret123\" https://admin:s3cr3t@example.com --api-key=AIzaSyDummyKey123456789012345";
        let clean = redact_secrets(raw);
        assert!(!clean.contains("mysecret123"));
        assert!(!clean.contains("s3cr3t"));
        assert!(!clean.contains("AIzaSyDummyKey"));
        assert!(clean.contains("https://admin:[REDACTED]@example.com"));
        assert!(clean.contains("Bearer [REDACTED]"));
    }

    #[test]
    fn preserves_normal_commands() {
        let raw = "git status --short && cargo test --workspace";
        assert_eq!(redact_secrets(raw), raw);
    }
}
