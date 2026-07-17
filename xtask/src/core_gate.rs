use std::process::Command;

/// True iff `path` is inside the fork-writable overlay (`clients/**`).
/// Normalizes Windows separators first.
#[must_use]
pub fn is_overlay_path(path: &str) -> bool {
    let p = path.replace('\\', "/");
    p.starts_with("clients/")
}

/// The changed paths that violate the core-gate (anything outside the overlay).
pub fn violations<'a, I: IntoIterator<Item = &'a str>>(paths: I) -> Vec<String> {
    paths
        .into_iter()
        .filter(|p| !p.trim().is_empty() && !is_overlay_path(p))
        .map(String::from)
        .collect()
}

/// Runs the gate: diff `<base>..HEAD`, fail if any non-overlay path changed.
/// Fail-safe: if `base` can't be resolved (canonical repo / shallow clone),
/// print a skip notice and succeed — the gate only enforces in a real fork.
///
/// # Errors
/// Returns an error only if `git` cannot be executed at all.
pub fn run(base: &str) -> anyhow::Result<bool> {
    // Does the base ref exist?
    let exists = Command::new("git")
        .args(["rev-parse", "--verify", "--quiet", base])
        .output()?;
    if !exists.status.success() {
        println!("core-gate: base ref '{base}' not found — skipping (not a fork context).");
        return Ok(true);
    }
    let out = Command::new("git")
        .args(["diff", "--name-only", &format!("{base}..HEAD")])
        .output()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let paths: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let v = violations(paths);
    if v.is_empty() {
        println!("core-gate: OK — only overlay (clients/**) changed relative to {base}.");
        Ok(true)
    } else {
        eprintln!(
            "core-gate: FAIL — a fork must not patch core. Offending paths (relative to {base}):"
        );
        for p in &v {
            eprintln!("  {p}");
        }
        eprintln!("Move client-specific changes under clients/<name>/, or send them upstream.");
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overlay_paths_recognized_both_separators() {
        assert!(is_overlay_path("clients/acme/config.toml"));
        assert!(is_overlay_path("clients\\acme\\build.profile")); // windows
        assert!(!is_overlay_path("src/policy.rs"));
        assert!(!is_overlay_path("Cargo.toml"));
        assert!(!is_overlay_path(".github/workflows/ci.yml"));
    }
    #[test]
    fn violations_are_the_non_overlay_paths() {
        let changed = ["clients/acme/config.toml", "src/policy.rs", "Cargo.toml"];
        let v = violations(changed);
        assert_eq!(
            v,
            vec!["src/policy.rs".to_string(), "Cargo.toml".to_string()]
        );
    }
    #[test]
    fn pure_overlay_change_has_no_violations() {
        let changed = ["clients/acme/config.toml", "clients/acme/build.profile"];
        assert!(violations(changed).is_empty());
    }
}
