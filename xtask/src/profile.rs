/// Parses a client `build.profile`'s `features = "a, b"` line into feature
/// names. Returns empty when absent or empty.
#[must_use]
pub fn parse_features(contents: &str) -> Vec<String> {
    for line in contents.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("features") {
            if let Some(val) = rest.trim_start().strip_prefix('=') {
                // Strip a trailing inline `# comment` before extracting the
                // quoted value, so `features = "id-ldap"  # note` doesn't
                // fold the comment text into the last feature name.
                let val = val.split('#').next().unwrap_or("");
                return val
                    .trim()
                    .trim_matches('"')
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_features_line() {
        assert_eq!(parse_features("features = \"id-ldap\"\n"), vec!["id-ldap"]);
        assert_eq!(
            parse_features("# comment\nfeatures = \"id-ldap, otel\"\n"),
            vec!["id-ldap", "otel"]
        );
        assert!(parse_features("features = \"\"").is_empty());
        assert!(parse_features("nothing here").is_empty());
    }

    #[test]
    fn strips_trailing_inline_comment() {
        assert_eq!(
            parse_features("features = \"id-ldap\" # x"),
            vec!["id-ldap"]
        );
    }
}
