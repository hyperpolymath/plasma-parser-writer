// SPDX-License-Identifier: MPL-2.0
// Copyright (c) Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// Policy evaluation — pure and total.
//
// `evaluate` is a pure function Policy × FactSet → Evaluation: no IO, no
// clocks, no randomness, no environment reads. Every partial case has a
// defined false/absent semantics (documented in docs/engine-v0-design.adoc),
// so any policy that passed schema validation evaluates without panicking.
// Facts iterate in BTree order, so findings arrive in deterministic order.

use crate::ast::{ActionKind, Condition, Modality, OverlayEffect, Policy, Resource, Rule, Subject};
use crate::facts::FactSet;
use crate::finding::{Evaluation, Finding, FindingStatus, Severity, Summary};
use plasma_parser::spdx::parse_spdx_expr;

/// A concrete instance a rule is checked against.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Instance {
    Repo,
    Path(String),
    Metadata(String),
}

impl Instance {
    fn label(&self) -> String {
        match self {
            Instance::Repo => "repo".to_string(),
            Instance::Path(p) => p.clone(),
            Instance::Metadata(k) => format!("metadata:{k}"),
        }
    }
}

/// Evaluate a policy against a fact set.
///
/// The loader validates policies, but callers can also construct `Policy`
/// values directly. Do not issue successful findings for such unvalidated
/// inputs: reject them explicitly before executing any rule.
pub fn evaluate(policy: &Policy, facts: &FactSet) -> Evaluation {
    if let Err(error) = crate::schema::validate(policy) {
        return Evaluation {
            root: facts.root.clone(),
            policy_id: policy.id.clone(),
            policy_version: policy.version,
            schema_version: policy.schema_version,
            findings: vec![Finding {
                rule_id: "__policy_admission__".to_owned(),
                modality: Modality::Obligation,
                severity: Severity::Error,
                subject: "repo".to_owned(),
                message: format!("policy rejected before evaluation: {error}"),
                rationale: Some(
                    "Only schema-validated policies can produce compliance findings".to_owned(),
                ),
                source: Some("plasma:schema".to_owned()),
                status: FindingStatus::Violation,
            }],
            summary: Summary {
                errors: 1,
                ..Summary::default()
            },
        };
    }

    let mut findings = Vec::new();

    for (rule, origin) in effective_rules(policy) {
        for instance in expand_subject(&rule.subject, facts) {
            if !eval_condition(&rule.condition, &instance, facts) {
                continue; // rule not applicable to this instance
            }
            findings.push(check_rule(rule, origin, &instance, facts));
        }
    }

    let mut summary = Summary::default();
    for finding in &findings {
        match finding.status {
            FindingStatus::Pass => summary.passes += 1,
            FindingStatus::Violation => match finding.severity {
                Severity::Error => summary.errors += 1,
                Severity::Warning => summary.warnings += 1,
                Severity::Info => summary.info += 1,
            },
        }
    }

    Evaluation {
        root: facts.root.clone(),
        policy_id: policy.id.clone(),
        policy_version: policy.version,
        schema_version: policy.schema_version,
        findings,
        summary,
    }
}

/// Base rules (minus any overridden by an overlay) followed by
/// overlay-added rules, each with its origin (None = base policy,
/// Some(id) = overlay). Shared with the action planner so both see the
/// same effective set.
pub(crate) fn effective_rules(policy: &Policy) -> Vec<(&Rule, Option<&str>)> {
    // Ids removed from the base set by an `override-rules` effect.
    let overridden: std::collections::BTreeSet<&str> = policy
        .overlays
        .iter()
        .flat_map(|o| &o.effects)
        .filter_map(|e| match e {
            OverlayEffect::OverrideRules { ids } => Some(ids.iter().map(String::as_str)),
            _ => None,
        })
        .flatten()
        .collect();

    let mut rules: Vec<(&Rule, Option<&str>)> = policy
        .rules
        .iter()
        .filter(|r| !overridden.contains(r.id.as_str()))
        .map(|r| (r, None))
        .collect();
    for overlay in &policy.overlays {
        for effect in &overlay.effects {
            if let OverlayEffect::AddRules { rules: added } = effect {
                rules.extend(added.iter().map(|r| (r, Some(overlay.id.as_str()))));
            }
        }
    }
    rules
}

/// Expand a subject to its concrete instances over the fact set.
fn expand_subject(subject: &Subject, facts: &FactSet) -> Vec<Instance> {
    match subject {
        Subject::Repo => vec![Instance::Repo],
        Subject::File { path } => vec![Instance::Path(path.clone())],
        Subject::FilePattern { patterns } => facts
            .files
            .iter()
            .filter(|file| patterns.iter().any(|p| glob_matches(p, file)))
            .map(|file| Instance::Path(file.clone()))
            .collect(),
        Subject::Metadata { key } => vec![Instance::Metadata(key.clone())],
        // Rejected at load; unreachable for validated policies. Defined
        // as empty to keep evaluation total regardless.
        Subject::Release { .. } => vec![],
    }
}

/// Glob matching over '/'-separated relative paths.
///
/// `**/` prefixes also match zero directories: "**/*.rs" matches both
/// "src/main.rs" and "main.rs".
pub(crate) fn glob_matches(pattern: &str, path: &str) -> bool {
    match glob::Pattern::new(pattern) {
        Ok(p) => {
            if p.matches(path) {
                return true;
            }
            // glob's "**/" requires at least one component; allow zero.
            if let Some(rest) = pattern.strip_prefix("**/") {
                if let Ok(p2) = glob::Pattern::new(rest) {
                    return p2.matches(path);
                }
            }
            false
        }
        Err(_) => false, // malformed pattern matches nothing (documented)
    }
}

/// Shell-like glob matching for declared tooling paths, as bash expands
/// globs with `globstar` and without `dotglob`. Matching is per `/`
/// component, so `*`, `?` and `[…]` never match `/`. A `**` component
/// matches zero or more whole components. A path component that starts
/// with `.` is matched only by a pattern component that itself starts with
/// a literal `.`, so `*`, `?`, `[…]` and `**` never reach a dotfile or
/// descend into a dot-directory.
///
/// The leading-dot rule is enforced here per component, not delegated to
/// the `glob` crate: with `require_literal_leading_dot`, glob 0.3.3 still
/// lets an empty `*` precede the dot, so `*.*` matched `.hidden.sh` and
/// `*.sh` matched `.sh`. Bash matches neither. This is the semantics a
/// shell-based tooling gate applies, so plasma never scopes out a file the
/// gate would not check. A malformed pattern matches nothing (tooling globs
/// are validated when the deed AST is read, so that cannot happen for deed
/// facts).
pub(crate) fn glob_matches_strict(pattern: &str, path: &str) -> bool {
    let pat: Vec<&str> = pattern.split('/').collect();
    let comps: Vec<&str> = path.split('/').collect();
    match_components(&pat, &comps)
}

/// Match pattern components against path components (see
/// [`glob_matches_strict`]). Recursion depth is bounded by the number of
/// components on each side.
fn match_components(pat: &[&str], comps: &[&str]) -> bool {
    match (pat.split_first(), comps.split_first()) {
        (None, None) => true,
        (None, Some(_)) => false,
        (Some((&"**", rest)), _) => {
            // Zero components, or consume one non-dot component and retry.
            match_components(rest, comps)
                || comps
                    .split_first()
                    .is_some_and(|(c, tail)| !c.starts_with('.') && match_components(pat, tail))
        }
        (Some(_), None) => false,
        (Some((p, prest)), Some((c, crest))) => {
            match_component(p, c) && match_components(prest, crest)
        }
    }
}

/// Match one pattern component against one path component.
fn match_component(p: &str, c: &str) -> bool {
    if c.starts_with('.') && !p.starts_with('.') {
        return false;
    }
    let opts = glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: true,
    };
    glob::Pattern::new(p)
        .map(|g| g.matches_with(c, opts))
        .unwrap_or(false)
}

/// Total condition semantics over (facts, instance).
fn eval_condition(condition: &Condition, instance: &Instance, facts: &FactSet) -> bool {
    match condition {
        Condition::True => true,
        Condition::Not { of } => !eval_condition(of, instance, facts),
        Condition::All { of } => of.iter().all(|c| eval_condition(c, instance, facts)),
        Condition::Any { of } => of.iter().any(|c| eval_condition(c, instance, facts)),
        Condition::RepoHasFile { path } => facts.files.iter().any(|f| glob_matches(path, f)),
        Condition::HasSpdxHeader => match instance {
            Instance::Path(p) => matches!(facts.spdx_headers.get(p), Some(Some(_))),
            _ => false,
        },
        Condition::SpdxLicenseIs { expr } => match instance {
            Instance::Path(p) => match facts.spdx_headers.get(p) {
                Some(Some(raw)) => spdx_equal(raw, expr),
                _ => false,
            },
            _ => false,
        },
        Condition::GovernanceFlagSet { key, value } => {
            facts.metadata.get(key).map(|v| v == value).unwrap_or(false)
        }
        Condition::VersionAtLeast { version } => facts
            .metadata
            .get("version")
            .and_then(|actual| compare_versions(actual, version))
            .unwrap_or(false),
        // The regex was validated at load. False when the file's content
        // was not collected (binary, oversized, or content facts absent) —
        // a defined, total semantics documented in engine-v0-design.adoc.
        Condition::FileMatchesPattern { path, pattern } => facts
            .file_contents
            .get(path)
            .map(|content| {
                regex::Regex::new(pattern)
                    .map(|re| re.is_match(content))
                    .unwrap_or(false)
            })
            .unwrap_or(false),
        // Deed conditions (schema 0.2): false when no deed facts were
        // supplied — callers must refuse to evaluate a deed-reading policy
        // without them (`Policy::needs_deed`), so this never yields a silent
        // pass at the CLI.
        Condition::DeedArchetypeIs { archetype } => facts
            .deed
            .as_ref()
            .and_then(|d| d.archetype.as_deref())
            .is_some_and(|a| a == archetype),
        Condition::InDeclaredWorkspace => match instance {
            Instance::Path(p) => facts.deed.as_ref().is_some_and(|d| d.in_workspace(p)),
            _ => false,
        },
        Condition::InDeclaredTooling => match instance {
            Instance::Path(p) => facts.deed.as_ref().is_some_and(|d| d.in_tooling(p)),
            _ => false,
        },
        Condition::SubjectPathMatches { patterns } => match instance {
            Instance::Path(p) => patterns.iter().any(|pat| glob_matches(pat, p)),
            _ => false,
        },
    }
}

/// Two SPDX expressions are equal when both parse and their parsed forms
/// agree; unparsable expressions compare by exact text.
fn spdx_equal(actual: &str, expected: &str) -> bool {
    match (parse_spdx_expr(actual), parse_spdx_expr(expected)) {
        (Ok(a), Ok(b)) => a == b,
        _ => actual.trim() == expected.trim(),
    }
}

/// Numeric dotted-version comparison: Some(actual >= minimum), None when
/// either side has no leading numeric component.
///
/// Components are compared as decimal strings, never parsed into a machine
/// integer: a component too large for `u64` used to end the list early and
/// so read as zero, which gave `1.0 >= 1.99999999999999999999`.
fn compare_versions(actual: &str, minimum: &str) -> Option<bool> {
    // Leading digits of each dotted part, up to the first part without any,
    // with leading zeros dropped (so zero is the empty string).
    fn components(s: &str) -> Option<Vec<&str>> {
        let parts: Vec<&str> = s
            .trim()
            .split('.')
            .map_while(|p| {
                let end = p.find(|c: char| !c.is_ascii_digit()).unwrap_or(p.len());
                (end > 0).then(|| p[..end].trim_start_matches('0'))
            })
            .collect();
        (!parts.is_empty()).then_some(parts)
    }
    let a = components(actual)?;
    let m = components(minimum)?;
    // Compare component-wise, treating missing components as zero. Without
    // leading zeros, the longer digit string is the larger number.
    for i in 0..a.len().max(m.len()) {
        let av = a.get(i).copied().unwrap_or("");
        let mv = m.get(i).copied().unwrap_or("");
        let order = av.len().cmp(&mv.len()).then_with(|| av.cmp(mv));
        if order.is_ne() {
            return Some(order.is_gt());
        }
    }
    Some(true)
}

/// Does the resource exist for this instance?
fn resource_exists(resource: &Resource, instance: &Instance, facts: &FactSet) -> bool {
    match resource {
        Resource::File { path } | Resource::Manifest { path } => {
            facts.files.iter().any(|f| glob_matches(path, f))
        }
        Resource::Header => match instance {
            Instance::Path(p) => matches!(facts.spdx_headers.get(p), Some(Some(_))),
            _ => false,
        },
        Resource::GovernanceField { key } => facts.metadata.contains_key(key),
        // Rejected at load; defined as absent to keep evaluation total.
        Resource::Release => false,
        Resource::SubjectFile => match instance {
            Instance::Path(p) => facts.files.contains(p),
            _ => false,
        },
    }
}

/// Is the resource structurally valid for this instance? Validity implies
/// existence. For headers, validity means the SPDX expression parses; for
/// everything else in v0, validity coincides with existence.
fn resource_valid(resource: &Resource, instance: &Instance, facts: &FactSet) -> bool {
    match resource {
        Resource::Header => match instance {
            Instance::Path(p) => match facts.spdx_headers.get(p) {
                Some(Some(raw)) => parse_spdx_expr(raw).is_ok(),
                _ => false,
            },
            _ => false,
        },
        _ => resource_exists(resource, instance, facts),
    }
}

fn describe_resource(resource: &Resource) -> String {
    match resource {
        Resource::File { path } => format!("file {path:?}"),
        Resource::Header => "SPDX header".to_string(),
        Resource::Manifest { path } => format!("manifest {path:?}"),
        Resource::GovernanceField { key } => format!("governance field {key:?}"),
        Resource::Release => "release".to_string(),
        Resource::SubjectFile => "file".to_string(),
    }
}

/// The deontic matrix (docs/engine-v0-design.adoc), as a function of four
/// finite inputs and nothing else. `exists` and `valid` describe the
/// resource for one instance; validity implies existence.
///
/// This is the whole verdict: every finding's status comes from here, so it
/// is the first target for the Creusot and Verus contracts in
/// PROOF-NEEDS.adoc. Its domain is small enough that the tests check it
/// exhaustively against the table.
fn violates(modality: Modality, action: &ActionKind, exists: bool, valid: bool) -> bool {
    let holds = match action {
        ActionKind::Present => exists,
        ActionKind::Absent => !exists,
        ActionKind::Valid => valid,
        // Defense in depth: even an illicit call that bypasses admission must
        // never report a reserved action as satisfied (including permission).
        ActionKind::ConsistentWith { .. } => return true,
    };
    match modality {
        Modality::Obligation => !holds,
        Modality::Prohibition => holds,
        Modality::Permission => false,
    }
}

/// Apply the deontic matrix for one (rule, instance) pair.
fn check_rule(rule: &Rule, origin: Option<&str>, instance: &Instance, facts: &FactSet) -> Finding {
    let exists = resource_exists(&rule.resource, instance, facts);
    let resource_desc = describe_resource(&rule.resource);

    let valid = resource_valid(&rule.resource, instance, facts);
    let violated = violates(rule.modality, &rule.action, exists, valid);
    let label = instance.label();

    let message = match (&rule.modality, &rule.action) {
        (_, ActionKind::ConsistentWith { .. }) => {
            format!("consistency action is reserved and cannot be evaluated for {label}")
        }
        (Modality::Permission, _) => format!("{resource_desc} is permitted for {label}"),
        (Modality::Obligation, ActionKind::Present) if exists => {
            format!("{resource_desc} present for {label}")
        }
        (Modality::Obligation, ActionKind::Present) => {
            format!("{resource_desc} missing for {label}")
        }
        (Modality::Obligation, ActionKind::Absent) if exists => {
            format!("{resource_desc} present for {label} but must be absent")
        }
        (Modality::Obligation, ActionKind::Absent) => {
            format!("{resource_desc} absent for {label}")
        }
        (Modality::Obligation, ActionKind::Valid) if valid => {
            format!("{resource_desc} valid for {label}")
        }
        (Modality::Obligation, ActionKind::Valid) => {
            format!("{resource_desc} invalid for {label}")
        }
        (Modality::Prohibition, ActionKind::Present) if exists => {
            format!("{resource_desc} present for {label} but is prohibited")
        }
        (Modality::Prohibition, ActionKind::Present) => {
            format!("{resource_desc} absent for {label}")
        }
        (Modality::Prohibition, ActionKind::Absent) if exists => {
            format!("{resource_desc} present for {label}")
        }
        (Modality::Prohibition, ActionKind::Absent) => {
            format!("{resource_desc} absent for {label} but its absence is prohibited")
        }
        (Modality::Prohibition, ActionKind::Valid) if valid => {
            format!("{resource_desc} valid for {label} but validity is prohibited")
        }
        (Modality::Prohibition, ActionKind::Valid) => {
            format!("{resource_desc} not valid for {label}")
        }
    };

    let source = rule
        .source
        .clone()
        .or_else(|| origin.map(|overlay_id| format!("overlay:{overlay_id}")));

    Finding {
        rule_id: rule.id.clone(),
        modality: rule.modality,
        severity: rule.severity,
        subject: label,
        message,
        rationale: rule.rationale.clone(),
        source,
        status: if violated {
            FindingStatus::Violation
        } else {
            FindingStatus::Pass
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{load_policy_str, PolicyFormat};
    use std::collections::{BTreeMap, BTreeSet};

    fn facts_with(files: &[&str], headers: &[(&str, Option<&str>)]) -> FactSet {
        FactSet {
            root: "test-root".to_string(),
            files: files.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>(),
            spdx_headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.map(|s| s.to_string())))
                .collect::<BTreeMap<_, _>>(),
            metadata: BTreeMap::new(),
            git: Default::default(),
            file_contents: BTreeMap::new(),
            deed: None,
            coverage: None,
        }
    }

    fn policy(doc: &str) -> Policy {
        load_policy_str(doc, PolicyFormat::Toml).unwrap()
    }

    /// The whole matrix, against the table in engine-v0-design.adoc. The
    /// domain is finite, so this is every case, not a sample.
    #[test]
    fn test_deontic_matrix_is_the_documented_table() {
        use ActionKind::{Absent, Present, Valid};
        use Modality::{Obligation, Permission, Prohibition};
        for (exists, valid) in [(false, false), (true, false), (true, true)] {
            let table = [
                (Obligation, Present, !exists),
                (Obligation, Absent, exists),
                (Obligation, Valid, !valid),
                (Prohibition, Present, exists),
                (Prohibition, Absent, !exists),
                (Prohibition, Valid, valid),
                (Permission, Present, false),
                (Permission, Absent, false),
                (Permission, Valid, false),
            ];
            for (modality, action, want) in table {
                assert_eq!(
                    violates(modality, &action, exists, valid),
                    want,
                    "{modality:?} {action:?} exists={exists} valid={valid}"
                );
            }
            let reserved = ActionKind::ConsistentWith { id: "d".into() };
            for modality in [Obligation, Prohibition, Permission] {
                assert!(violates(modality, &reserved, exists, valid));
            }
        }
    }

    #[test]
    fn test_version_components_never_overflow() {
        let huge = "1.99999999999999999999999";
        assert_eq!(compare_versions("1.0", huge), Some(false));
        assert_eq!(compare_versions(huge, "1.0"), Some(true));
        assert_eq!(compare_versions(huge, huge), Some(true));
        assert_eq!(compare_versions("01.002", "1.2"), Some(true));
        assert_eq!(compare_versions("1.10", "1.9"), Some(true));
        assert_eq!(compare_versions("1", "1.0.0"), Some(true));
        assert_eq!(compare_versions("beta", "1.0"), None);
        assert_eq!(compare_versions("1.0", ""), None);
    }

    #[test]
    fn test_glob_zero_component_doublestar() {
        assert!(glob_matches("**/*.rs", "main.rs"));
        assert!(glob_matches("**/*.rs", "src/deep/main.rs"));
        assert!(!glob_matches("**/*.rs", "main.toml"));
        assert!(glob_matches("LICENSE*", "LICENSE"));
        assert!(!glob_matches("LICENSE*", "docs/LICENSE"));
    }

    #[test]
    fn test_obligation_present_violation_and_pass() {
        let p = policy(
            r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }

[[rules]]
id = "license-present"
modality = "obligation"
subject = { type = "repo" }
resource = { type = "file", path = "LICENSE*" }
action = { type = "present" }
"#,
        );
        let bad = evaluate(&p, &facts_with(&["README.md"], &[]));
        assert_eq!(bad.summary.errors, 1);
        assert_eq!(bad.findings[0].status, FindingStatus::Violation);

        let good = evaluate(&p, &facts_with(&["LICENSE", "README.md"], &[]));
        assert_eq!(good.summary.errors, 0);
        assert_eq!(good.summary.passes, 1);
    }

    #[test]
    fn test_prohibition_present() {
        let p = policy(
            r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }

[[rules]]
id = "no-lockfiles"
modality = "prohibition"
severity = "warning"
subject = { type = "repo" }
resource = { type = "file", path = "package-lock.json" }
action = { type = "present" }
"#,
        );
        let bad = evaluate(&p, &facts_with(&["package-lock.json"], &[]));
        assert_eq!(bad.summary.warnings, 1);

        let good = evaluate(&p, &facts_with(&["Cargo.lock"], &[]));
        assert_eq!(good.summary.warnings, 0);
        assert_eq!(good.summary.passes, 1);
    }

    #[test]
    fn test_file_pattern_header_rule() {
        let p = policy(
            r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }

[[rules]]
id = "headers"
modality = "obligation"
severity = "warning"
subject = { type = "file-pattern", patterns = ["**/*.rs"] }
resource = { type = "header" }
action = { type = "present" }
"#,
        );
        let facts = facts_with(
            &["src/a.rs", "src/b.rs", "README.md"],
            &[("src/a.rs", Some("MPL-2.0")), ("src/b.rs", None)],
        );
        let eval = evaluate(&p, &facts);
        assert_eq!(eval.summary.warnings, 1);
        assert_eq!(eval.summary.passes, 1);
        let violation = eval
            .findings
            .iter()
            .find(|f| f.status == FindingStatus::Violation)
            .unwrap();
        assert_eq!(violation.subject, "src/b.rs");
    }

    #[test]
    fn test_header_valid_action() {
        let p = policy(
            r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }

[[rules]]
id = "headers-parse"
modality = "obligation"
severity = "warning"
subject = { type = "file-pattern", patterns = ["**/*.rs"] }
resource = { type = "header" }
condition = { type = "has-spdx-header" }
action = { type = "valid" }
"#,
        );
        let facts = facts_with(
            &["good.rs", "bad.rs", "none.rs"],
            &[
                ("good.rs", Some("MIT OR Apache-2.0")),
                ("bad.rs", Some("NOT ) A ( LICENSE")),
                ("none.rs", None),
            ],
        );
        let eval = evaluate(&p, &facts);
        // none.rs is filtered out by the condition; bad.rs violates.
        assert_eq!(eval.summary.warnings, 1);
        assert_eq!(eval.summary.passes, 1);
    }

    #[test]
    fn test_condition_gates_rule() {
        let p = policy(
            r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }

[[rules]]
id = "changelog-once-versioned"
modality = "obligation"
subject = { type = "repo" }
resource = { type = "file", path = "CHANGELOG*" }
condition = { type = "version-at-least", version = "1.0" }
action = { type = "present" }
"#,
        );
        // No version metadata: condition false, rule not applicable.
        let eval = evaluate(&p, &facts_with(&["README.md"], &[]));
        assert_eq!(eval.findings.len(), 0);

        // Version >= 1.0: rule applies and is violated.
        let mut facts = facts_with(&["README.md"], &[]);
        facts
            .metadata
            .insert("version".to_string(), "1.2.0".to_string());
        let eval = evaluate(&p, &facts);
        assert_eq!(eval.summary.errors, 1);
    }

    #[test]
    fn test_permission_never_violates() {
        let p = policy(
            r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }

[[rules]]
id = "vendoring-permitted"
modality = "permission"
subject = { type = "repo" }
resource = { type = "file", path = "vendor/**" }
action = { type = "present" }
"#,
        );
        let eval = evaluate(&p, &facts_with(&[], &[]));
        assert_eq!(eval.summary.errors, 0);
        assert_eq!(eval.summary.passes, 1);
    }

    #[test]
    fn test_override_disables_base_rule() {
        // Base requires a LICENSE; overlay overrides that rule away.
        let p = policy(
            r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }

[[rules]]
id = "license-present"
modality = "obligation"
subject = { type = "repo" }
resource = { type = "file", path = "LICENSE*" }
action = { type = "present" }

[[overlays]]
id = "vendored-exemption"
applies_to = []

[[overlays.effects]]
type = "override-rules"
ids = ["license-present"]
"#,
        );
        // No LICENSE, but the rule is overridden away → no findings at all.
        let eval = evaluate(&p, &facts_with(&["README.md"], &[]));
        assert_eq!(eval.findings.len(), 0);
    }

    #[test]
    fn test_override_with_replacement() {
        // Base marks missing LICENSE an error; overlay overrides it and adds
        // a same-id replacement at warning severity.
        let p = policy(
            r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }

[[rules]]
id = "license-present"
modality = "obligation"
severity = "error"
subject = { type = "repo" }
resource = { type = "file", path = "LICENSE*" }
action = { type = "present" }

[[overlays]]
id = "relax"
applies_to = []

[[overlays.effects]]
type = "override-rules"
ids = ["license-present"]

[[overlays.effects]]
type = "add-rules"

[[overlays.effects.rules]]
id = "license-present"
modality = "obligation"
severity = "warning"
subject = { type = "repo" }
resource = { type = "file", path = "LICENSE*" }
action = { type = "present" }
"#,
        );
        let eval = evaluate(&p, &facts_with(&["README.md"], &[]));
        // Exactly one finding, at the replacement's warning severity.
        assert_eq!(eval.summary.errors, 0);
        assert_eq!(eval.summary.warnings, 1);
        assert_eq!(eval.findings[0].source.as_deref(), Some("overlay:relax"));
    }

    #[test]
    fn test_overlay_rules_carry_origin() {
        let p = policy(
            r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }
rules = []

[[overlays]]
id = "extra"
applies_to = []

[[overlays.effects]]
type = "add-rules"

[[overlays.effects.rules]]
id = "extra-rule"
modality = "obligation"
subject = { type = "repo" }
resource = { type = "file", path = "SECURITY.md" }
action = { type = "present" }
"#,
        );
        let eval = evaluate(&p, &facts_with(&[], &[]));
        assert_eq!(eval.summary.errors, 1);
        assert_eq!(eval.findings[0].source.as_deref(), Some("overlay:extra"));
    }

    #[test]
    fn test_file_matches_pattern() {
        use std::collections::BTreeMap;
        let p = policy(
            r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }

[[rules]]
id = "no-todo-in-shipped"
modality = "prohibition"
severity = "warning"
subject = { type = "repo" }
resource = { type = "file", path = "src/lib.rs" }
condition = { type = "file-matches-pattern", path = "src/lib.rs", pattern = "TODO" }
action = { type = "present" }
"#,
        );

        // Content present and matching → prohibition fires (violation).
        let mut facts = facts_with(&["src/lib.rs"], &[]);
        facts.file_contents.insert(
            "src/lib.rs".to_string(),
            "fn x() {} // TODO later\n".to_string(),
        );
        let eval = evaluate(&p, &facts);
        assert_eq!(eval.summary.warnings, 1);

        // Content present, no match → condition false → rule not applicable.
        let mut clean = facts_with(&["src/lib.rs"], &[]);
        clean
            .file_contents
            .insert("src/lib.rs".to_string(), "fn x() {}\n".to_string());
        assert_eq!(evaluate(&p, &clean).findings.len(), 0);

        // Content not collected → condition false → not applicable (total).
        let no_content = FactSet {
            file_contents: BTreeMap::new(),
            ..facts_with(&["src/lib.rs"], &[])
        };
        assert_eq!(evaluate(&p, &no_content).findings.len(), 0);
    }

    #[test]
    fn test_determinism_identical_runs() {
        let p = crate::schema::builtin_repo_hygiene();
        let facts = facts_with(
            &["LICENSE", "README.adoc", "src/main.rs", "Cargo.toml"],
            &[
                ("src/main.rs", Some("MPL-2.0")),
                ("Cargo.toml", Some("MPL-2.0")),
            ],
        );
        let a = evaluate(&p, &facts);
        let b = evaluate(&p, &facts);
        assert_eq!(a, b);
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            serde_json::to_string(&b).unwrap()
        );
    }

    #[test]
    fn test_version_compare() {
        assert_eq!(compare_versions("1.2.3", "1.0"), Some(true));
        assert_eq!(compare_versions("0.9", "1.0"), Some(false));
        assert_eq!(compare_versions("1.0.0", "1.0"), Some(true));
        assert_eq!(compare_versions("2", "1.9.9"), Some(true));
        assert_eq!(compare_versions("garbage", "1.0"), None);
    }

    fn deed(archetype: Option<&str>, workspaces: &[&str]) -> crate::deed::DeedFacts {
        crate::deed::DeedFacts {
            archetype: archetype.map(str::to_string),
            workspaces: workspaces
                .iter()
                .map(|p| crate::deed::Workspace {
                    path: p.to_string(),
                    archetype: None,
                })
                .collect(),
            tooling: vec![],
        }
    }

    #[test]
    fn test_deed_conditions_are_total_over_instances() {
        let ws = Condition::InDeclaredWorkspace;
        let arch = Condition::DeedArchetypeIs {
            archetype: "docs".into(),
        };
        let spm = Condition::SubjectPathMatches {
            patterns: vec!["**/third_party/**".into()],
        };
        let mut facts = facts_with(&["w/a.rs", "third_party/b.rs"], &[]);
        let instances = [
            Instance::Repo,
            Instance::Metadata("version".into()),
            Instance::Path("w/a.rs".into()),
            Instance::Path("third_party/b.rs".into()),
            Instance::Path("".into()),
        ];
        // No deed facts: deed conditions are false everywhere.
        for i in &instances {
            assert!(!eval_condition(&ws, i, &facts));
            assert!(!eval_condition(&arch, i, &facts));
        }
        facts.deed = Some(deed(Some("docs"), &["w"]));
        // Non-path instances: path conditions are false; archetype is a
        // repo-level fact, true for every instance.
        for i in &instances[..2] {
            assert!(!eval_condition(&ws, i, &facts));
            assert!(!eval_condition(&spm, i, &facts));
            assert!(eval_condition(&arch, i, &facts));
        }
        assert!(eval_condition(&ws, &instances[2], &facts));
        assert!(!eval_condition(&ws, &instances[3], &facts));
        assert!(eval_condition(&spm, &instances[3], &facts));
        assert!(!eval_condition(&spm, &instances[2], &facts));
        // Archetype is case-sensitive, exact.
        facts.deed = Some(deed(Some("Docs"), &[]));
        assert!(!eval_condition(&arch, &Instance::Repo, &facts));
        facts.deed = Some(deed(None, &[]));
        assert!(!eval_condition(&arch, &Instance::Repo, &facts));
    }

    #[test]
    fn test_excluded_is_never_reported() {
        // Property: for the bundled docs-only rule, a file under a declared
        // workspace never yields a finding of any status, whatever else the
        // tree holds. (third_party is skipped by the deep walk itself, so it
        // never reaches the fact set; see tests/docs_only.rs.)
        let p = crate::schema::builtin_docs_only();
        let files = [
            "w/a.rs",
            "w/deep/x/Cargo.toml",
            "w/.hidden/s.sh",
            "w/q.py",
            "wx/a.rs",
            "src/lib.rs",
            "README.adoc",
        ];
        let excluded = ["w/a.rs", "w/deep/x/Cargo.toml", "w/.hidden/s.sh", "w/q.py"];
        // Every subset of the files, to vary "whatever else".
        for mask in 0u32..(1 << files.len()) {
            let present: Vec<&str> = files
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, f)| *f)
                .collect();
            let mut facts = facts_with(&present, &[]);
            facts.deed = Some(deed(Some("docs"), &["w"]));
            facts.coverage = Some(crate::facts::Coverage::of(crate::facts::WalkProfile::Deep));
            let eval = crate::coverage::evaluate_checked(&p, &facts).unwrap();
            for f in &eval.findings {
                assert!(
                    !excluded.contains(&f.subject.as_str()),
                    "excluded {} was reported (mask {mask:b})",
                    f.subject
                );
            }
            // Control: every present, non-excluded code file IS reported.
            for f in ["wx/a.rs", "src/lib.rs"] {
                assert_eq!(
                    present.contains(&f),
                    eval.findings.iter().any(|x| x.subject == f),
                    "{f} (mask {mask:b})"
                );
            }
        }
    }

    #[test]
    fn test_docs_only_evaluation_is_deterministic() {
        let p = crate::schema::builtin_docs_only();
        let mut facts = facts_with(&["a.rs", "b/package.json", "w/c.zig"], &[]);
        facts.deed = Some(deed(Some("docs"), &["w"]));
        let a = serde_json::to_string(&evaluate(&p, &facts)).unwrap();
        let b = serde_json::to_string(&evaluate(&p, &facts)).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn test_in_declared_tooling_is_total() {
        let c = Condition::InDeclaredTooling;
        let mut facts = facts_with(&["scripts/a.sh"], &[]);
        let p = Instance::Path("scripts/a.sh".into());
        // No deed facts: false everywhere.
        for i in [&p, &Instance::Repo, &Instance::Metadata("k".into())] {
            assert!(!eval_condition(&c, i, &facts));
        }
        let mut d = deed(Some("docs"), &[]);
        d.tooling = vec![crate::deed::ToolingSet {
            paths: vec!["scripts/*.sh".into()],
            check: crate::deed::ToolingCheck::Shell,
        }];
        facts.deed = Some(d);
        assert!(eval_condition(&c, &p, &facts));
        assert!(!eval_condition(
            &c,
            &Instance::Path("scripts/x/a.sh".into()),
            &facts
        ));
        assert!(!eval_condition(&c, &Instance::Repo, &facts));
        assert!(!eval_condition(&c, &Instance::Metadata("k".into()), &facts));
    }

    #[test]
    fn test_subject_file_resource() {
        let facts = facts_with(&["a.rs"], &[]);
        let r = Resource::SubjectFile;
        assert!(resource_exists(&r, &Instance::Path("a.rs".into()), &facts));
        assert!(!resource_exists(&r, &Instance::Path("b.rs".into()), &facts));
        assert!(!resource_exists(&r, &Instance::Repo, &facts));
        assert!(!resource_exists(
            &r,
            &Instance::Metadata("k".into()),
            &facts
        ));
    }
}

#[cfg(test)]
mod strict_glob_tests {
    use super::glob_matches_strict as m;

    #[test]
    fn star_does_not_cross_separator() {
        assert!(m("build/just/*.sh", "build/just/x.sh"));
        assert!(!m("build/just/*.sh", "build/just/sub/x.sh"));
        assert!(!m("*.sh", "a/x.sh"));
        assert!(m("*.sh", "x.sh"));
        assert!(!m("scripts/?.sh", "scripts/a/b.sh"));
    }

    #[test]
    fn double_star_matches_zero_or_more_components() {
        assert!(m("scripts/**/*.sh", "scripts/x.sh"));
        assert!(m("scripts/**/*.sh", "scripts/a/x.sh"));
        assert!(m("scripts/**/*.sh", "scripts/a/b/c/x.sh"));
        assert!(!m("scripts/**/*.sh", "other/scripts/x.sh"));
        assert!(m("**/*.sh", "x.sh"));
        assert!(m("**/*.sh", "a/b/x.sh"));
        assert!(m("a/**/b/**/c.sh", "a/b/c.sh"));
        assert!(m("a/**/b/**/c.sh", "a/x/b/y/z/c.sh"));
        assert!(m("a/**/b/**/c.sh", "a/x/b/c.sh"));
        assert!(m("a/**/b/**/c.sh", "a/b/y/c.sh"));
        // `**` is only special as a whole component.
        assert!(!m("scripts**/x.sh", "scripts/a/x.sh"));
    }

    #[test]
    fn leading_dot_must_be_spelled() {
        // bash without dotglob: `*` does not match a leading dot.
        assert!(!m("tools/*.sh", "tools/.hidden.sh"));
        assert!(m("tools/.*.sh", "tools/.hidden.sh"));
        assert!(!m("*.sh", ".hidden.sh"));
        assert!(!m("tools/?hidden.sh", "tools/.hidden.sh"));
        assert!(!m("tools/[.]hidden.sh", "tools/.hidden.sh"));
        // An empty `*` before the dot must not slip past the rule (glob 0.3.3
        // alone allows it).
        assert!(!m("tools/*.*", "tools/.hidden.sh"));
        assert!(!m("*.*", ".x.sh"));
        assert!(!m("tools/*.sh", "tools/.sh"));
        assert!(!m("tools/**/*.*", "tools/a/.x.sh"));
        assert!(!m("tools/*/x.sh", "tools/.d/x.sh"));
        assert!(m("tools/.*", "tools/.sh"));
        // `**` does not descend into a dot-directory, through either the
        // direct match or the zero-component collapse.
        assert!(!m("tools/**/*.sh", "tools/.d/x.sh"));
        assert!(!m("**/*.sh", ".d/x.sh"));
        assert!(!m("**/x.sh", "a/.d/x.sh"));
        assert!(m("tools/.d/*.sh", "tools/.d/x.sh"));
        assert!(m("tools/.d/**/*.sh", "tools/.d/e/x.sh"));
        // Controls: ordinary names are unaffected, and a dot elsewhere in a
        // component is not a leading dot.
        assert!(m("tools/*.sh", "tools/visible.sh"));
        assert!(m("tools/**/*.sh", "tools/d/x.sh"));
        assert!(m("tools/*.sh", "tools/a.b.sh"));
        assert!(m("**/*.sh", "x.sh"));
    }

    #[test]
    fn exact_and_case_sensitive() {
        assert!(m("deploy.sh", "deploy.sh"));
        assert!(!m("deploy.sh", "Deploy.sh"));
        assert!(!m("deploy.sh", "x/deploy.sh"));
    }
}
