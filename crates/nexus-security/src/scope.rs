use crate::SecurityError;
use chrono::{DateTime, Utc};
use nexus_store::{NewSecurityScope, SecurityScopeRecord};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone)]
pub enum TargetKind {
    UrlHost { full_url: String, host: String },
    CidrV4 { raw: String, net: u32, prefix: u8 },
    Ip(IpAddr),
    Hostname(String),
}

impl TargetKind {
    pub fn display_target(&self) -> String {
        match self {
            TargetKind::UrlHost { full_url, .. } => full_url.clone(),
            TargetKind::CidrV4 { raw, .. } => raw.clone(),
            TargetKind::Ip(ip) => ip.to_string(),
            TargetKind::Hostname(h) => h.clone(),
        }
    }

    pub fn host_token(&self) -> String {
        match self {
            TargetKind::UrlHost { host, .. } => host.clone(),
            TargetKind::CidrV4 { raw, .. } => raw.clone(),
            TargetKind::Ip(ip) => ip.to_string(),
            TargetKind::Hostname(h) => h.clone(),
        }
    }
}

fn has_unsafe_shell_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                '&' | '|' | ';' | '$' | '`' | '>' | '<' | '(' | ')' | '"' | '\'' | '\\'
            )
    })
}

fn parse_cidr_v4(raw: &str) -> Option<(u32, u8, Ipv4Addr)> {
    let (ip_str, prefix_str) = raw.split_once('/')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    Some((u32::from(ip) & mask, prefix, ip))
}

fn is_rfc1918_or_loopback(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private() || ip.is_link_local()
}

pub fn parse_scope_rule_entry(raw: &str) -> Result<String, SecurityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SecurityError::InvalidScope(
            "Entri scope tidak boleh kosong.".to_string(),
        ));
    }
    if trimmed.len() > 255 || has_unsafe_shell_chars(trimmed) || trimmed.starts_with('-') {
        return Err(SecurityError::InvalidScope(format!(
            "Entri target '{trimmed}' mengandung karakter terlarang."
        )));
    }
    if let Some((_, prefix, ip)) = parse_cidr_v4(trimmed) {
        if !is_rfc1918_or_loopback(ip) && prefix < 24 {
            return Err(SecurityError::InvalidScope(format!(
                "CIDR publik '{trimmed}' terlalu lebar. Gunakan rentang spesifik >= /24 atau IP/lab lokal."
            )));
        }
        if is_rfc1918_or_loopback(ip) && prefix < 16 {
            return Err(SecurityError::InvalidScope(format!(
                "CIDR lab '{trimmed}' maksimal selebar /16 demi keselamatan."
            )));
        }
        return Ok(trimmed.to_string());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    // Hostname rule
    if trimmed.contains('/') || trimmed.contains('*') {
        return Err(SecurityError::InvalidScope(format!(
            "Wildcard atau slash pada hostname '{trimmed}' tidak diizinkan; sebutkan host eksplisit atau CIDR IPv4."
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(SecurityError::InvalidScope(format!(
            "Hostname scope '{trimmed}' tidak valid."
        )));
    }
    Ok(trimmed.trim_end_matches('.').to_ascii_lowercase())
}

pub fn validate_scope_definition(
    req: &NewSecurityScope,
) -> Result<NewSecurityScope, SecurityError> {
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(SecurityError::InvalidScope(
            "Nama scope wajib diisi.".to_string(),
        ));
    }
    let auth_ref = req.authorization_ref.trim().to_string();
    if auth_ref.is_empty() {
        return Err(SecurityError::InvalidScope(
            "Deklarasi kepemilikan lab atau referensi otorisasi tertulis wajib diisi.".to_string(),
        ));
    }

    let mut clean_allow = Vec::new();
    for entry in &req.target_allowlist {
        for part in entry.split([',', '\n', ';']) {
            let p = part.trim();
            if !p.is_empty() {
                clean_allow.push(parse_scope_rule_entry(p)?);
            }
        }
    }
    if clean_allow.is_empty() {
        return Err(SecurityError::InvalidScope(
            "Allowlist target wajib berisi minimal satu host, IP, atau CIDR IPv4.".to_string(),
        ));
    }

    let mut clean_excl = Vec::new();
    for entry in &req.exclusions {
        for part in entry.split([',', '\n', ';']) {
            let p = part.trim();
            if !p.is_empty() {
                clean_excl.push(parse_scope_rule_entry(p)?);
            }
        }
    }

    if req.permitted_tests.is_empty() {
        return Err(SecurityError::InvalidScope(
            "Pilih minimal satu jenis pengujian defensif yang diizinkan.".to_string(),
        ));
    }

    let win_start = req.time_window_start.trim().to_string();
    let win_end = req.time_window_end.trim().to_string();
    if !win_start.is_empty() && !win_end.is_empty() {
        let start_dt = DateTime::parse_from_rfc3339(&win_start).map_err(|_| {
            SecurityError::InvalidScope("Format waktu mulai harus RFC3339/ISO valid.".to_string())
        })?;
        let end_dt = DateTime::parse_from_rfc3339(&win_end).map_err(|_| {
            SecurityError::InvalidScope("Format waktu selesai harus RFC3339/ISO valid.".to_string())
        })?;
        if end_dt <= start_dt {
            return Err(SecurityError::InvalidScope(
                "Waktu selesai window harus lebih besar dari waktu mulai.".to_string(),
            ));
        }
    }

    Ok(NewSecurityScope {
        workspace_id: req.workspace_id.clone(),
        name,
        lab_profile: req.lab_profile.trim().to_string(),
        authorization_type: req.authorization_type.trim().to_string(),
        authorization_ref: auth_ref,
        target_allowlist: clean_allow,
        exclusions: clean_excl,
        permitted_tests: req.permitted_tests.clone(),
        time_window_start: win_start,
        time_window_end: win_end,
        max_rate_per_sec: req.max_rate_per_sec.clamp(1, 20),
        notes: req.notes.trim().to_string(),
    })
}

pub fn parse_target_input(raw: &str, expect_url: bool) -> Result<TargetKind, SecurityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || has_unsafe_shell_chars(trimmed)
        || trimmed.starts_with('-')
    {
        return Err(SecurityError::InvalidInput(
            "Target tidak boleh kosong, mengandung spasi, diawali '-', atau berisi karakter shell."
                .to_string(),
        ));
    }

    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let lower_scheme = scheme.to_ascii_lowercase();
        if lower_scheme != "http" && lower_scheme != "https" {
            return Err(SecurityError::InvalidInput(
                "URL target hanya mendukung skema http:// atau https://.".to_string(),
            ));
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(SecurityError::InvalidInput(
                "Authority URL tidak valid atau mengandung userinfo '@'.".to_string(),
            ));
        }
        let host = if authority.starts_with('[') {
            let end = authority.find(']').ok_or_else(|| {
                SecurityError::InvalidInput("Format IPv6 pada URL tidak lengkap.".to_string())
            })?;
            authority[1..end].to_string()
        } else {
            authority
                .split(':')
                .next()
                .unwrap_or("")
                .trim_end_matches('.')
                .to_ascii_lowercase()
        };
        if host.is_empty() {
            return Err(SecurityError::InvalidInput(
                "Host pada URL kosong.".to_string(),
            ));
        }
        return Ok(TargetKind::UrlHost {
            full_url: trimmed.to_string(),
            host,
        });
    }

    if expect_url {
        return Err(SecurityError::InvalidInput(
            "Target pemeriksaan HTTP/ZAP harus berupa URL valid (http:// atau https://)."
                .to_string(),
        ));
    }

    if parse_cidr_v4(trimmed).is_some() {
        let (net, prefix, _) = parse_cidr_v4(trimmed).unwrap();
        return Ok(TargetKind::CidrV4 {
            raw: trimmed.to_string(),
            net,
            prefix,
        });
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(TargetKind::Ip(ip));
    }

    // Also allow host:port strictly for TLS inspect when bare host:port given
    if let Some((host_part, port_part)) = trimmed.rsplit_once(':') {
        if !host_part.contains(':') && port_part.parse::<u16>().is_ok() {
            let h = host_part.trim_end_matches('.').to_ascii_lowercase();
            return Ok(TargetKind::Hostname(h));
        }
    }

    let h = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if !h
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(SecurityError::InvalidInput(format!(
            "Target '{trimmed}' tidak valid."
        )));
    }
    Ok(TargetKind::Hostname(h))
}

fn target_matches_rule(target: &TargetKind, rule: &str) -> bool {
    let target_host = target.host_token();

    if let Some((rule_net, rule_prefix, _)) = parse_cidr_v4(rule) {
        let rule_mask = if rule_prefix == 0 {
            0
        } else {
            !0u32 << (32 - rule_prefix)
        };
        match target {
            TargetKind::CidrV4 { net, prefix, .. } => {
                *prefix >= rule_prefix && (*net & rule_mask) == rule_net
            }
            TargetKind::Ip(IpAddr::V4(v4)) => (u32::from(*v4) & rule_mask) == rule_net,
            TargetKind::UrlHost { host, .. } | TargetKind::Hostname(host) => {
                if let Ok(v4) = host.parse::<Ipv4Addr>() {
                    (u32::from(v4) & rule_mask) == rule_net
                } else {
                    false
                }
            }
            _ => false,
        }
    } else if let Ok(rule_ip) = rule.parse::<IpAddr>() {
        match target {
            TargetKind::Ip(ip) => *ip == rule_ip,
            TargetKind::UrlHost { host, .. } | TargetKind::Hostname(host) => {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    ip == rule_ip
                } else {
                    host == "localhost" && rule_ip.is_loopback()
                }
            }
            TargetKind::CidrV4 { net, prefix, .. } => {
                matches!(rule_ip, IpAddr::V4(v4) if *prefix == 32 && u32::from(v4) == *net)
            }
        }
    } else {
        // Hostname rule
        let clean_rule = rule.trim_end_matches('.').to_ascii_lowercase();
        let lower_target = target_host.to_ascii_lowercase();
        if lower_target == clean_rule {
            return true;
        }
        if clean_rule == "localhost" {
            if let Ok(ip) = lower_target.parse::<IpAddr>() {
                return ip.is_loopback();
            }
        }
        false
    }
}

pub fn check_target_against_scope(
    scope: &SecurityScopeRecord,
    raw_target: &str,
    test_kind: &str,
    expect_url: bool,
    require_confirmed: bool,
    confirmed_by_user: bool,
    now_utc: DateTime<Utc>,
) -> Result<TargetKind, SecurityError> {
    if require_confirmed && !confirmed_by_user {
        return Err(SecurityError::ConfirmationRequired);
    }

    if !scope.permitted_tests.iter().any(|t| t == test_kind) {
        return Err(SecurityError::ScopeDenied(format!(
            "Jenis pengujian '{test_kind}' tidak termasuk dalam daftar izin scope '{}'.",
            scope.name
        )));
    }

    if !scope.time_window_start.trim().is_empty() {
        let start = DateTime::parse_from_rfc3339(scope.time_window_start.trim())
            .map(|d| d.with_timezone(&Utc))
            .map_err(|_| SecurityError::InvalidScope("Window mulai scope rusak.".to_string()))?;
        if now_utc < start {
            return Err(SecurityError::ScopeDenied(format!(
                "Window pengujian scope '{}' belum dibuka (mulai {}).",
                scope.name, scope.time_window_start
            )));
        }
    }

    if !scope.time_window_end.trim().is_empty() {
        let end = DateTime::parse_from_rfc3339(scope.time_window_end.trim())
            .map(|d| d.with_timezone(&Utc))
            .map_err(|_| SecurityError::InvalidScope("Window selesai scope rusak.".to_string()))?;
        if now_utc > end {
            return Err(SecurityError::ScopeDenied(format!(
                "Window pengujian scope '{}' sudah kedaluwarsa pada {}.",
                scope.name, scope.time_window_end
            )));
        }
    }

    let parsed = parse_target_input(raw_target, expect_url)?;

    for excl in &scope.exclusions {
        if target_matches_rule(&parsed, excl) {
            return Err(SecurityError::ScopeDenied(format!(
                "Target '{}' termasuk daftar pengecualian (exclusion: '{excl}').",
                parsed.display_target()
            )));
        }
    }

    let allowed = scope
        .target_allowlist
        .iter()
        .any(|rule| target_matches_rule(&parsed, rule));
    if !allowed {
        return Err(SecurityError::ScopeDenied(format!(
            "Target '{}' tidak berada di dalam allowlist scope '{}'.",
            parsed.display_target(),
            scope.name
        )));
    }

    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn sample_scope() -> SecurityScopeRecord {
        let now = Utc::now();
        SecurityScopeRecord {
            id: "s1".to_string(),
            workspace_id: None,
            name: "Lab Test".to_string(),
            lab_profile: "localhost".to_string(),
            authorization_type: "owned_lab".to_string(),
            authorization_ref: "Owned local docker/dev lab".to_string(),
            target_allowlist: vec!["127.0.0.1".to_string(), "192.168.56.0/24".to_string()],
            exclusions: vec!["192.168.56.1".to_string()],
            permitted_tests: vec!["passive_headers".to_string(), "nmap_inventory".to_string()],
            time_window_start: (now - Duration::hours(1)).to_rfc3339(),
            time_window_end: (now + Duration::hours(2)).to_rfc3339(),
            max_rate_per_sec: 5,
            notes: String::new(),
            created_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
        }
    }

    #[test]
    fn enforces_allowlist_exclusions_windows_and_confirmation() {
        let scope = sample_scope();
        let now = Utc::now();

        // Allowed URL inside loopback allowlist
        assert!(check_target_against_scope(
            &scope,
            "http://127.0.0.1:8080/health",
            "passive_headers",
            true,
            false,
            false,
            now
        )
        .is_ok());

        // Allowed CIDR member
        assert!(check_target_against_scope(
            &scope,
            "192.168.56.25",
            "nmap_inventory",
            false,
            true,
            true,
            now
        )
        .is_ok());

        // Exclusion overrides allowlist
        assert!(matches!(
            check_target_against_scope(
                &scope,
                "192.168.56.1",
                "nmap_inventory",
                false,
                true,
                true,
                now
            ),
            Err(SecurityError::ScopeDenied(_))
        ));

        // Out-of-scope target rejected
        assert!(matches!(
            check_target_against_scope(&scope, "8.8.8.8", "nmap_inventory", false, true, true, now),
            Err(SecurityError::ScopeDenied(_))
        ));

        // Active scan without confirmation rejected
        assert!(matches!(
            check_target_against_scope(
                &scope,
                "127.0.0.1",
                "nmap_inventory",
                false,
                true,
                false,
                now
            ),
            Err(SecurityError::ConfirmationRequired)
        ));

        // Authority @ bypass trick rejected
        assert!(matches!(
            check_target_against_scope(
                &scope,
                "http://127.0.0.1@evil.example/",
                "passive_headers",
                true,
                false,
                false,
                now
            ),
            Err(SecurityError::InvalidInput(_))
        ));

        // Expired window rejected
        let past = now + Duration::hours(5);
        assert!(matches!(
            check_target_against_scope(
                &scope,
                "127.0.0.1",
                "nmap_inventory",
                false,
                true,
                true,
                past
            ),
            Err(SecurityError::ScopeDenied(_))
        ));
    }

    #[test]
    fn rejects_broad_public_cidr_in_scope_definition() {
        let bad = NewSecurityScope {
            workspace_id: None,
            name: "Bad".to_string(),
            lab_profile: "authorized_engagement".to_string(),
            authorization_type: "written_authorization".to_string(),
            authorization_ref: "Ticket #1".to_string(),
            target_allowlist: vec!["1.2.0.0/16".to_string()],
            exclusions: vec![],
            permitted_tests: vec!["nmap_inventory".to_string()],
            time_window_start: String::new(),
            time_window_end: String::new(),
            max_rate_per_sec: 5,
            notes: String::new(),
        };
        assert!(validate_scope_definition(&bad).is_err());
    }
}
