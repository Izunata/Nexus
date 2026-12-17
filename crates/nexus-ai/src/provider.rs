use crate::prompts::{
    build_system_prompt, extract_proposals_from_reply, preview_and_redact_context, AiContextItem,
    AiProposedToolCall,
};
use crate::AiError;
use nexus_history::redact_secrets;
use nexus_store::AiProviderRecord;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiChatRequest {
    pub provider_id: String,
    pub task_kind: String,
    pub user_prompt: String,
    pub context_items: Vec<AiContextItem>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiChatResponse {
    pub provider_name: String,
    pub model_id: String,
    pub reply_markdown: String,
    pub proposed_commands: Vec<String>,
    pub proposed_tools: Vec<AiProposedToolCall>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub estimated_cost_usd: Option<f64>,
    pub prompt_chars: usize,
    pub redactions_applied: bool,
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub fn validate_provider_base_url(kind: &str, raw_url: &str) -> Result<String, AiError> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    let is_loopback = lower.starts_with("http://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("http://[::1]");
    if lower.starts_with("https://") {
        return Ok(trimmed.to_string());
    }
    if is_loopback && (kind == "ollama_local" || kind == "openai_compatible") {
        return Ok(trimmed.to_string());
    }
    Err(AiError::InvalidConfig(
        "Base URL remote wajib memakai HTTPS (HTTP tanpa TLS hanya diperbolehkan untuk localhost/127.0.0.1)."
            .to_string(),
    ))
}

fn find_curl_exe() -> Result<PathBuf, AiError> {
    let sys = PathBuf::from(r"C:\Windows\System32\curl.exe");
    if sys.is_file() {
        return Ok(sys);
    }
    Err(AiError::RequestFailed(
        "curl".to_string(),
        "C:\\Windows\\System32\\curl.exe tidak ditemukan.".to_string(),
    ))
}

pub fn send_ai_request(
    provider: &AiProviderRecord,
    api_key: Option<&str>,
    temp_dir: &Path,
    req: &AiChatRequest,
) -> Result<AiChatResponse, AiError> {
    let base_url = validate_provider_base_url(&provider.provider_kind, &provider.base_url)?;
    let preview = preview_and_redact_context(&req.task_kind, &req.user_prompt, &req.context_items);
    let redactions_applied = preview.items.iter().any(|i| i.secrets_redacted);
    let system_prompt = build_system_prompt();

    let (endpoint, headers, body_json) = match provider.provider_kind.as_str() {
        "openai_compatible" => {
            let key = api_key
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| AiError::MissingApiKey(provider.name.clone()))?;
            let url = if base_url.ends_with("/chat/completions") {
                base_url
            } else {
                format!("{base_url}/chat/completions")
            };
            let body = json!({
                "model": provider.model_id,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": preview.assembled_prompt}
                ],
                "temperature": 0.2
            });
            (
                url,
                vec![
                    "Content-Type: application/json".to_string(),
                    format!("Authorization: Bearer {key}"),
                ],
                body,
            )
        }
        "anthropic" => {
            let key = api_key
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| AiError::MissingApiKey(provider.name.clone()))?;
            let url = if base_url.ends_with("/v1/messages") {
                base_url
            } else {
                format!("{base_url}/v1/messages")
            };
            let body = json!({
                "model": provider.model_id,
                "max_tokens": 1400,
                "system": system_prompt,
                "messages": [
                    {"role": "user", "content": preview.assembled_prompt}
                ]
            });
            (
                url,
                vec![
                    "Content-Type: application/json".to_string(),
                    format!("x-api-key: {key}"),
                    "anthropic-version: 2023-06-01".to_string(),
                ],
                body,
            )
        }
        "gemini" => {
            let key = api_key
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| AiError::MissingApiKey(provider.name.clone()))?;
            let url = format!(
                "{base_url}/v1beta/models/{}:generateContent",
                provider.model_id
            );
            let body = json!({
                "systemInstruction": {
                    "parts": [{"text": system_prompt}]
                },
                "contents": [
                    {
                        "role": "user",
                        "parts": [{"text": preview.assembled_prompt}]
                    }
                ],
                "generationConfig": {
                    "temperature": 0.2
                }
            });
            (
                url,
                vec![
                    "Content-Type: application/json".to_string(),
                    format!("x-goog-api-key: {key}"),
                ],
                body,
            )
        }
        "ollama_local" => {
            let url = if base_url.ends_with("/api/chat") {
                base_url
            } else {
                format!("{base_url}/api/chat")
            };
            let body = json!({
                "model": provider.model_id,
                "stream": false,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": preview.assembled_prompt}
                ]
            });
            (
                url,
                vec!["Content-Type: application/json".to_string()],
                body,
            )
        }
        other => {
            return Err(AiError::InvalidConfig(format!(
                "Provider '{other}' tidak dikenal."
            )))
        }
    };

    fs::create_dir_all(temp_dir)?;
    let req_file = temp_dir.join(format!("ai-req-{}.json", Uuid::new_v4()));
    let _guard = TempFileGuard(req_file.clone());
    let body_bytes =
        serde_json::to_vec(&body_json).map_err(|e| AiError::ParseFailed(e.to_string()))?;
    fs::write(&req_file, &body_bytes)?;

    let (status_code, resp_text) = post_json_via_curl_stdin_config(&endpoint, &headers, &req_file)?;
    if !(200..300).contains(&status_code) {
        return Err(AiError::RequestFailed(
            provider.name.clone(),
            format!(
                "HTTP {status_code}: {}",
                redact_secrets(&resp_text)
                    .chars()
                    .take(400)
                    .collect::<String>()
            ),
        ));
    }

    let parsed: Value = serde_json::from_str(&resp_text)
        .map_err(|e| AiError::ParseFailed(format!("JSON respons tidak valid: {e}")))?;

    let (raw_text, in_tok, out_tok) = match provider.provider_kind.as_str() {
        "openai_compatible" => {
            let text = parsed["choices"][0]["message"]["content"]
                .as_str()
                .ok_or_else(|| {
                    AiError::ParseFailed("Field choices[0].message.content kosong.".to_string())
                })?
                .to_string();
            let it = parsed["usage"]["prompt_tokens"]
                .as_u64()
                .unwrap_or(preview.estimated_input_tokens);
            let ot = parsed["usage"]["completion_tokens"]
                .as_u64()
                .unwrap_or((text.chars().count() as u64).div_ceil(4));
            (text, it, ot)
        }
        "anthropic" => {
            let text = parsed["content"][0]["text"]
                .as_str()
                .ok_or_else(|| AiError::ParseFailed("Field content[0].text kosong.".to_string()))?
                .to_string();
            let it = parsed["usage"]["input_tokens"]
                .as_u64()
                .unwrap_or(preview.estimated_input_tokens);
            let ot = parsed["usage"]["output_tokens"]
                .as_u64()
                .unwrap_or((text.chars().count() as u64).div_ceil(4));
            (text, it, ot)
        }
        "gemini" => {
            let text = parsed["candidates"][0]["content"]["parts"][0]["text"]
                .as_str()
                .ok_or_else(|| {
                    AiError::ParseFailed(
                        "Field candidates[0].content.parts[0].text kosong.".to_string(),
                    )
                })?
                .to_string();
            let it = parsed["usageMetadata"]["promptTokenCount"]
                .as_u64()
                .unwrap_or(preview.estimated_input_tokens);
            let ot = parsed["usageMetadata"]["candidatesTokenCount"]
                .as_u64()
                .unwrap_or((text.chars().count() as u64).div_ceil(4));
            (text, it, ot)
        }
        "ollama_local" => {
            let text = parsed["message"]["content"]
                .as_str()
                .ok_or_else(|| AiError::ParseFailed("Field message.content kosong.".to_string()))?
                .to_string();
            let it = parsed["prompt_eval_count"]
                .as_u64()
                .unwrap_or(preview.estimated_input_tokens);
            let ot = parsed["eval_count"]
                .as_u64()
                .unwrap_or((text.chars().count() as u64).div_ceil(4));
            (text, it, ot)
        }
        _ => unreachable!(),
    };

    let (clean_markdown, proposed_commands, proposed_tools) =
        extract_proposals_from_reply(&raw_text);

    // Zero cost for local Ollama; conservative rough estimate omitted (None) for arbitrary custom models
    let estimated_cost_usd = if provider.provider_kind == "ollama_local" {
        Some(0.0)
    } else {
        None
    };

    Ok(AiChatResponse {
        provider_name: provider.name.clone(),
        model_id: provider.model_id.clone(),
        reply_markdown: redact_secrets(&clean_markdown),
        proposed_commands,
        proposed_tools,
        input_tokens: in_tok,
        output_tokens: out_tok,
        estimated_cost_usd,
        prompt_chars: preview.total_chars,
        redactions_applied,
    })
}

fn post_json_via_curl_stdin_config(
    endpoint: &str,
    headers: &[String],
    body_file: &Path,
) -> Result<(u16, String), AiError> {
    let curl = find_curl_exe()?;
    let mut cfg = String::new();
    cfg.push_str("silent\nshow-error\n");
    cfg.push_str("request = \"POST\"\n");
    cfg.push_str(&format!("url = \"{}\"\n", escape_curl_cfg(endpoint)));
    for h in headers {
        cfg.push_str(&format!("header = \"{}\"\n", escape_curl_cfg(h)));
    }
    cfg.push_str(&format!(
        "data-binary = \"@{}\"\n",
        escape_curl_cfg(&body_file.to_string_lossy())
    ));
    cfg.push_str("write-out = \"\\n__NEXUS_HTTP_CODE__%{http_code}\"\n");

    let mut cmd = Command::new(curl);
    cmd.args(["--max-time", "60", "--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| AiError::RequestFailed("curl".to_string(), e.to_string()))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg.as_bytes());
    }

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let t_out = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stdout_pipe {
            let _ = p.take(2 * 1024 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let t_err = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stderr_pipe {
            let _ = p.take(64 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if start.elapsed() >= Duration::from_secs(65) {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(40));
    };

    let out = t_out.join().unwrap_or_default();
    let err = t_err.join().unwrap_or_default();

    let marker = "\n__NEXUS_HTTP_CODE__";
    if let Some(idx) = out.rfind(marker) {
        let body = out[..idx].to_string();
        let code_str = out[idx + marker.len()..].trim();
        let code = code_str.parse::<u16>().unwrap_or(0);
        Ok((code, body))
    } else if !status.map(|s| s.success()).unwrap_or(false) {
        Err(AiError::RequestFailed(
            "HTTP".to_string(),
            redact_secrets(err.trim()),
        ))
    } else {
        Ok((200, out))
    }
}

fn escape_curl_cfg(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::net::TcpListener;

    #[test]
    fn redacts_context_extracts_proposals_and_completes_local_http_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ai server");
        let port = listener.local_addr().unwrap().port();

        let srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]).into_owned();
                assert!(req_str.contains("Authorization: Bearer test-api-key-123"));
                assert!(!req_str.contains("MY_RAW_PASSWORD"));
                assert!(req_str.contains("[REDACTED]"));

                let reply_payload = json!({
                    "choices": [{
                        "message": {
                            "content": "Masalah port 8080 bentrok.\n\n```nexus-proposals\n{\"proposedCommands\": [\"Get-Process -Id 1234\"], \"proposedTools\": [{\"tool\": \"list_network_ports\", \"arg\": \"\", \"reason\": \"Cek port lokal\"}, {\"tool\": \"rm_rf_evil\", \"arg\": \"/\", \"reason\": \"blocked\"}]}\n```"
                        }
                    }],
                    "usage": {
                        "prompt_tokens": 42,
                        "completion_tokens": 18
                    }
                });
                let body = reply_payload.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let provider = AiProviderRecord {
            id: "p1".to_string(),
            name: "Mock OpenAI".to_string(),
            provider_kind: "openai_compatible".to_string(),
            base_url: format!("http://127.0.0.1:{port}/v1"),
            model_id: "gpt-test".to_string(),
            is_default: true,
            enabled: true,
            created_at: String::new(),
            updated_at: String::new(),
        };

        let tmp = env::temp_dir().join(format!("nexus-ai-test-{}", Uuid::new_v4()));
        let req = AiChatRequest {
            provider_id: "p1".to_string(),
            task_kind: "Analisis Log".to_string(),
            user_prompt: "Kenapa server gagal start?".to_string(),
            context_items: vec![AiContextItem {
                kind: "log_lines".to_string(),
                label: "app.log".to_string(),
                content: "ERROR password=MY_RAW_PASSWORD bind failed".to_string(),
            }],
        };

        let resp =
            send_ai_request(&provider, Some("test-api-key-123"), &tmp, &req).expect("mock ai call");
        assert!(resp.redactions_applied);
        assert!(resp.reply_markdown.contains("Masalah port 8080 bentrok"));
        assert_eq!(resp.proposed_commands, vec!["Get-Process -Id 1234"]);
        assert_eq!(resp.proposed_tools.len(), 1);
        assert_eq!(resp.proposed_tools[0].tool, "list_network_ports");
        assert_eq!(resp.input_tokens, 42);
        assert_eq!(resp.output_tokens, 18);

        let _ = srv.join();
        let _ = fs::remove_dir_all(&tmp);
    }
}
