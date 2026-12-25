#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlScheme {
    Https,
    /// Permitido únicamente tras confirmación explícita del usuario en UI.
    HttpRequiresWarning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedUrl {
    pub scheme: UrlScheme,
    pub host: String,
    pub port: Option<u16>,
    pub has_punycode_label: bool,
    pub has_non_ascii_host: bool,
    pub normalized_url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlRejectReason {
    Empty,
    ControlOrBidiChar,
    LeadingOrTrailingWhitespace,
    UncOrLocalPath,
    MissingScheme,
    DisallowedScheme,
    MissingAuthoritySeparator,
    EmptyHost,
    UserInfoPresent,
    InvalidHost,
    InvalidPort,
}

pub fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

pub fn validate_outbound_url(raw: &str) -> Result<ValidatedUrl, UrlRejectReason> {
    if raw.is_empty() {
        return Err(UrlRejectReason::Empty);
    }
    if raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(UrlRejectReason::ControlOrBidiChar);
    }
    if raw.trim() != raw {
        return Err(UrlRejectReason::LeadingOrTrailingWhitespace);
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(UrlRejectReason::UncOrLocalPath);
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return Err(UrlRejectReason::UncOrLocalPath);
    }

    let Some((scheme_raw, after_scheme)) = raw.split_once(':') else {
        return Err(UrlRejectReason::MissingScheme);
    };

    let scheme = if scheme_raw.eq_ignore_ascii_case("https") {
        UrlScheme::Https
    } else if scheme_raw.eq_ignore_ascii_case("http") {
        UrlScheme::HttpRequiresWarning
    } else {
        return Err(UrlRejectReason::DisallowedScheme);
    };

    let Some(rest) = after_scheme.strip_prefix("//") else {
        return Err(UrlRejectReason::MissingAuthoritySeparator);
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(UrlRejectReason::EmptyHost);
    }
    if authority.contains('@') {
        return Err(UrlRejectReason::UserInfoPresent);
    }
    if authority
        .chars()
        .any(|c| c.is_whitespace() || c == '\\' || c == '[' || c == ']')
    {
        return Err(UrlRejectReason::InvalidHost);
    }

    let (host_raw, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let parsed = p
            .parse::<u16>()
            .ok()
            .filter(|&n| n > 0 && p.bytes().all(|b| b.is_ascii_digit()))
            .ok_or(UrlRejectReason::InvalidPort)?;
        (h, Some(parsed))
    } else {
        (authority, None)
    };

    if host_raw.is_empty() || host_raw.contains(':') {
        return Err(UrlRejectReason::EmptyHost);
    }

    let host = host_raw.to_ascii_lowercase();
    let has_punycode_label = host.split('.').any(|label| label.starts_with("xn--"));
    let has_non_ascii_host = !host.is_ascii();

    let scheme_lower = match scheme {
        UrlScheme::Https => "https",
        UrlScheme::HttpRequiresWarning => "http",
    };
    let tail = &rest[authority_end..];
    let normalized_url = match port {
        Some(p) => format!("{scheme_lower}://{host}:{p}{tail}"),
        None => format!("{scheme_lower}://{host}{tail}"),
    };

    Ok(ValidatedUrl {
        scheme,
        host,
        port,
        has_punycode_label,
        has_non_ascii_host,
        normalized_url,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn allows_https_and_flags_http() {
        let ok = validate_outbound_url("https://Example.COM/docs?a=1").unwrap();
        assert_eq!(ok.scheme, UrlScheme::Https);
        assert_eq!(ok.host, "example.com");
        assert!(!ok.has_punycode_label);

        let warn = validate_outbound_url("http://example.com").unwrap();
        assert_eq!(warn.scheme, UrlScheme::HttpRequiresWarning);
    }

    #[test]
    fn rejects_dangerous_schemes_unc_and_bidi() {
        for bad in [
            "file:///C:/Windows/System32/cmd.exe",
            "javascript:alert(1)",
            "ms-msdt:/id PCWDiagnostic",
            r"\\attacker\share",
            r"C:\Windows\win.ini",
            "https://google.com@evil.test/login",
            "https://example.com/\u{202E}txt.exe",
            "https://example.com:0/path",
            "https://example.com:99999/path",
            "https://example.com\\evil",
        ] {
            assert!(
                validate_outbound_url(bad).is_err(),
                "debía rechazarse: {bad}"
            );
        }
    }

    #[test]
    fn flags_punycode_and_non_ascii_hosts() {
        let p = validate_outbound_url("https://xn--pple-43d.com/").unwrap();
        assert!(p.has_punycode_label);

        let u = validate_outbound_url("https://münchen.example/").unwrap();
        assert!(u.has_non_ascii_host);
    }

    proptest! {
        #[test]
        fn validator_never_panics_on_arbitrary_input(s in ".*") {
            let _ = validate_outbound_url(&s);
        }
    }
}
