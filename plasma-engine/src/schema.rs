// SPDX-License-Identifier: MPL-2.0
// Copyright (c) Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// Policy schema — versioned loading and validation.
//
// Every construct the v0 evaluator cannot give exact semantics to is
// rejected HERE, at load time, never mid-evaluation. This keeps
// `evaluate` total: any policy that loads, evaluates.

use crate::ast::{
    ActionKind, Condition, OverlayEffect, Policy, PolicyVersion, Resource, Rule, Subject,
};
use std::path::Path;
use thiserror::Error;

/// The newest policy schema version this engine implements. Schema minors
/// are additive: a 0.1 document loads unchanged; constructs introduced in
/// 0.2 (deed conditions, subject-path-matches, the subject-file resource)
/// are refused in a document that declares 0.1; the 0.3 rule field
/// `requires_walk` is refused in a document that declares 0.1 or 0.2 (an
/// older engine would otherwise ignore it and scan less than the rule needs).
pub const SCHEMA_VERSION: PolicyVersion = PolicyVersion { major: 0, minor: 3 };

/// The oldest schema version this engine still loads.
pub const MIN_SCHEMA_VERSION: PolicyVersion = PolicyVersion { major: 0, minor: 1 };

/// Policy document formats accepted by the loader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyFormat {
    Toml,
    Json,
}

/// Errors produced while loading or validating a policy document.
#[derive(Debug, Error)]
pub enum SchemaError {
    #[error("cannot read policy file: {0}")]
    Io(#[from] std::io::Error),
    #[error("cannot parse policy TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("cannot parse policy JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error(
        "unsupported schema version {found} (this engine implements {supported}); \
         migrate the policy or upgrade the engine"
    )]
    UnsupportedSchemaVersion {
        found: PolicyVersion,
        supported: PolicyVersion,
    },
    #[error("rule {rule_id}: {construct} is schema-reserved and not evaluable in v0")]
    ReservedConstruct { rule_id: String, construct: String },
    #[error("overlay {overlay_id}: {construct} is schema-reserved and not evaluable in v0")]
    ReservedOverlayEffect {
        overlay_id: String,
        construct: String,
    },
    #[error("duplicate rule id: {0}")]
    DuplicateRuleId(String),
    #[error("overlay {overlay_id}: override-rules targets unknown base rule id {rule_id}")]
    OverrideUnknownRule { overlay_id: String, rule_id: String },
    #[error("rule {rule_id}: file-matches-pattern regex {pattern:?} does not compile: {source}")]
    InvalidRegex {
        rule_id: String,
        pattern: String,
        source: regex::Error,
    },
    #[error("rule {rule_id}: {construct} needs schema_version {needs} or later (document declares {declared})")]
    ConstructNeedsSchema {
        rule_id: String,
        construct: String,
        needs: PolicyVersion,
        declared: PolicyVersion,
    },
    #[error("rule {rule_id}: glob {pattern:?} is malformed: {message}")]
    InvalidGlob {
        rule_id: String,
        pattern: String,
        message: String,
    },
    #[error("unknown policy file extension {0:?}: use .toml or .json")]
    UnknownExtension(String),
}

/// Load and validate a policy from a file, picking the format by extension.
pub fn load_policy(path: &Path) -> Result<Policy, SchemaError> {
    let format = match path.extension().and_then(|e| e.to_str()) {
        Some("toml") => PolicyFormat::Toml,
        Some("json") => PolicyFormat::Json,
        other => {
            return Err(SchemaError::UnknownExtension(
                other.unwrap_or("<none>").to_string(),
            ))
        }
    };
    let content = std::fs::read_to_string(path)?;
    load_policy_str(&content, format)
}

/// Load and validate a policy from a string in the given format.
pub fn load_policy_str(content: &str, format: PolicyFormat) -> Result<Policy, SchemaError> {
    let policy: Policy = match format {
        PolicyFormat::Toml => toml::from_str(content)?,
        PolicyFormat::Json => serde_json::from_str(content)?,
    };
    validate(&policy)?;
    Ok(policy)
}

/// The repo-hygiene policy bundled with the engine. Guaranteed to load.
pub fn builtin_repo_hygiene() -> Policy {
    let content = include_str!("../policies/repo-hygiene.plasma.toml");
    load_policy_str(content, PolicyFormat::Toml).expect("bundled repo-hygiene policy must be valid")
}

/// The docs-only policy bundled with the engine. Guaranteed to load.
pub fn builtin_docs_only() -> Policy {
    let content = include_str!("../policies/docs-only.plasma.toml");
    load_policy_str(content, PolicyFormat::Toml).expect("bundled docs-only policy must be valid")
}

/// Validate a parsed policy against v0 evaluability rules.
pub(crate) fn validate(policy: &Policy) -> Result<(), SchemaError> {
    if policy.schema_version < MIN_SCHEMA_VERSION || policy.schema_version > SCHEMA_VERSION {
        return Err(SchemaError::UnsupportedSchemaVersion {
            found: policy.schema_version,
            supported: SCHEMA_VERSION,
        });
    }

    // `modify-rules` is still schema-reserved (its diff semantics are
    // underspecified); `override-rules` is supported as of schema 0.1.
    for overlay in &policy.overlays {
        for effect in &overlay.effects {
            if let OverlayEffect::ModifyRules { .. } = effect {
                return Err(SchemaError::ReservedOverlayEffect {
                    overlay_id: overlay.id.clone(),
                    construct: "modify-rules".to_string(),
                });
            }
        }
    }

    // Base rule ids must be unique among themselves.
    let mut base_ids = std::collections::BTreeSet::new();
    for rule in &policy.rules {
        if !base_ids.insert(rule.id.clone()) {
            return Err(SchemaError::DuplicateRuleId(rule.id.clone()));
        }
    }

    // Every overridden id must name a real base rule. Collect the set so
    // an added rule may legally reuse an overridden id (a replacement).
    let mut overridden = std::collections::BTreeSet::new();
    for overlay in &policy.overlays {
        for effect in &overlay.effects {
            if let OverlayEffect::OverrideRules { ids } = effect {
                for id in ids {
                    if !base_ids.contains(id) {
                        return Err(SchemaError::OverrideUnknownRule {
                            overlay_id: overlay.id.clone(),
                            rule_id: id.clone(),
                        });
                    }
                    overridden.insert(id.clone());
                }
            }
        }
    }

    // Effective base ids (minus overridden) plus every overlay-added id
    // must be collision-free. A replacement — an added rule whose id was
    // overridden — is allowed precisely because the base rule is gone.
    let mut seen_ids: std::collections::BTreeSet<String> =
        base_ids.difference(&overridden).cloned().collect();
    for overlay in &policy.overlays {
        for effect in &overlay.effects {
            if let OverlayEffect::AddRules { rules } = effect {
                for rule in rules {
                    if !seen_ids.insert(rule.id.clone()) {
                        return Err(SchemaError::DuplicateRuleId(rule.id.clone()));
                    }
                }
            }
        }
    }

    // Validate every rule (base + overlay-added), including overridden base
    // rules — they must still be well-formed even though evaluation skips
    // them, so a later override removal doesn't resurrect a bad rule.
    let added = policy.overlays.iter().flat_map(|o| {
        o.effects.iter().filter_map(|e| match e {
            OverlayEffect::AddRules { rules } => Some(rules.iter()),
            _ => None,
        })
    });
    for rule in policy.rules.iter().chain(added.flatten()) {
        validate_rule(rule, policy.schema_version)?;
    }

    Ok(())
}

/// Reject rules using schema-reserved constructs the v0 evaluator has no
/// semantics for.
fn validate_rule(rule: &Rule, declared: PolicyVersion) -> Result<(), SchemaError> {
    let reserved = |construct: &str| SchemaError::ReservedConstruct {
        rule_id: rule.id.clone(),
        construct: construct.to_string(),
    };

    if matches!(rule.subject, Subject::Release { .. }) {
        return Err(reserved("subject release"));
    }
    if matches!(rule.resource, Resource::Release) {
        return Err(reserved("resource release"));
    }
    if matches!(rule.action, ActionKind::ConsistentWith { .. }) {
        return Err(reserved("action consistent-with"));
    }
    // requires_walk (schema 0.3): an engine that predates it would ignore
    // the field and run a narrower walk than the rule declares.
    const V0_3: PolicyVersion = PolicyVersion { major: 0, minor: 3 };
    let construct_0_3 = if rule.requires_walk.is_some() {
        Some("rule field requires_walk")
    } else {
        rule.condition.schema_0_3_construct()
    };
    if let (true, Some(construct)) = (declared < V0_3, construct_0_3) {
        return Err(SchemaError::ConstructNeedsSchema {
            rule_id: rule.id.clone(),
            construct: construct.to_string(),
            needs: V0_3,
            declared,
        });
    }
    // Constructs added in schema 0.2 are refused in a 0.1 document, so a
    // document's declared version tells every reader what it may contain.
    const V0_2: PolicyVersion = PolicyVersion { major: 0, minor: 2 };
    if declared < V0_2 {
        let construct = if matches!(rule.resource, Resource::SubjectFile) {
            Some("resource subject-file")
        } else {
            rule.condition.schema_0_2_construct()
        };
        if let Some(construct) = construct {
            return Err(SchemaError::ConstructNeedsSchema {
                rule_id: rule.id.clone(),
                construct: construct.to_string(),
                needs: V0_2,
                declared,
            });
        }
    }
    // A malformed glob matches nothing. In a prohibition or a file-pattern
    // subject that is a rule which can never fire, so refuse it here.
    match &rule.subject {
        Subject::FilePattern { patterns } => {
            for pattern in patterns {
                validate_glob(pattern, &rule.id)?;
            }
        }
        // `file` names one literal path, not a glob.
        Subject::Repo | Subject::File { .. } | Subject::Metadata { .. } => {}
        Subject::Release { .. } => {}
    }
    if let Resource::File { path } | Resource::Manifest { path } = &rule.resource {
        validate_glob(path, &rule.id)?;
    }
    validate_condition(&rule.condition, &rule.id)
}

/// Refuse a glob that does not compile.
fn validate_glob(pattern: &str, rule_id: &str) -> Result<(), SchemaError> {
    match glob::Pattern::new(pattern) {
        Ok(_) => Ok(()),
        Err(e) => Err(SchemaError::InvalidGlob {
            rule_id: rule_id.to_string(),
            pattern: pattern.to_string(),
            message: e.to_string(),
        }),
    }
}

fn validate_condition(condition: &Condition, rule_id: &str) -> Result<(), SchemaError> {
    match condition {
        // The regex must compile at load, so evaluation stays total.
        Condition::FileMatchesPattern { pattern, .. } => match regex::Regex::new(pattern) {
            Ok(_) => Ok(()),
            Err(source) => Err(SchemaError::InvalidRegex {
                rule_id: rule_id.to_string(),
                pattern: pattern.clone(),
                source,
            }),
        },
        // A malformed exclusion glob would match nothing, silently turning
        // `not subject-path-matches` into "exclude nothing"; refuse it.
        Condition::SubjectPathMatches { patterns } => {
            for pattern in patterns {
                validate_glob(pattern, rule_id)?;
            }
            Ok(())
        }
        Condition::RepoHasFile { path } => validate_glob(path, rule_id),
        Condition::Not { of } => validate_condition(of, rule_id),
        Condition::All { of } | Condition::Any { of } => {
            for c in of {
                validate_condition(c, rule_id)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_builtin_loads() {
        let policy = builtin_repo_hygiene();
        assert_eq!(policy.id, "repo-hygiene");
        // repo-hygiene is a 0.1 document and still loads under a 0.2 engine.
        assert_eq!(policy.schema_version, MIN_SCHEMA_VERSION);
        assert!(!policy.rules.is_empty());
    }

    #[test]
    fn test_rejects_future_schema() {
        let doc = r#"
schema_version = { major = 9, minor = 0 }
id = "future"
version = { major = 1, minor = 0 }
rules = []
"#;
        let err = load_policy_str(doc, PolicyFormat::Toml).unwrap_err();
        assert!(matches!(err, SchemaError::UnsupportedSchemaVersion { .. }));
    }

    #[test]
    fn test_rejects_reserved_action() {
        let doc = r#"
schema_version = { major = 0, minor = 1 }
id = "reserved"
version = { major = 1, minor = 0 }

[[rules]]
id = "r1"
modality = "obligation"
subject = { type = "repo" }
resource = { type = "file", path = "LICENSE" }
action = { type = "consistent-with", id = "decision-1" }
"#;
        let err = load_policy_str(doc, PolicyFormat::Toml).unwrap_err();
        assert!(matches!(err, SchemaError::ReservedConstruct { .. }));
    }

    #[test]
    fn test_rejects_duplicate_rule_ids() {
        let doc = r#"
schema_version = { major = 0, minor = 1 }
id = "dupes"
version = { major = 1, minor = 0 }

[[rules]]
id = "same"
modality = "obligation"
subject = { type = "repo" }
resource = { type = "file", path = "LICENSE" }
action = { type = "present" }

[[rules]]
id = "same"
modality = "obligation"
subject = { type = "repo" }
resource = { type = "file", path = "README" }
action = { type = "present" }
"#;
        let err = load_policy_str(doc, PolicyFormat::Toml).unwrap_err();
        assert!(matches!(err, SchemaError::DuplicateRuleId(_)));
    }

    #[test]
    fn test_override_unknown_rule_rejected() {
        let doc = r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }

[[rules]]
id = "real"
modality = "obligation"
subject = { type = "repo" }
resource = { type = "file", path = "LICENSE" }
action = { type = "present" }

[[overlays]]
id = "o"
applies_to = []

[[overlays.effects]]
type = "override-rules"
ids = ["does-not-exist"]
"#;
        let err = load_policy_str(doc, PolicyFormat::Toml).unwrap_err();
        assert!(matches!(err, SchemaError::OverrideUnknownRule { .. }));
    }

    #[test]
    fn test_override_allows_same_id_replacement() {
        let doc = r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }

[[rules]]
id = "r"
modality = "obligation"
subject = { type = "repo" }
resource = { type = "file", path = "LICENSE" }
action = { type = "present" }

[[overlays]]
id = "o"
applies_to = []

[[overlays.effects]]
type = "override-rules"
ids = ["r"]

[[overlays.effects]]
type = "add-rules"

[[overlays.effects.rules]]
id = "r"
modality = "obligation"
subject = { type = "repo" }
resource = { type = "file", path = "README" }
action = { type = "present" }
"#;
        // Replacing an overridden id is not a duplicate.
        assert!(load_policy_str(doc, PolicyFormat::Toml).is_ok());
    }

    #[test]
    fn test_invalid_regex_rejected_at_load() {
        let doc = r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }

[[rules]]
id = "bad-regex"
modality = "prohibition"
subject = { type = "repo" }
resource = { type = "file", path = "a.rs" }
condition = { type = "file-matches-pattern", path = "a.rs", pattern = "( unbalanced" }
action = { type = "present" }
"#;
        let err = load_policy_str(doc, PolicyFormat::Toml).unwrap_err();
        assert!(matches!(err, SchemaError::InvalidRegex { .. }));
    }

    #[test]
    fn test_valid_file_matches_pattern_loads() {
        let doc = r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }

[[rules]]
id = "ok-regex"
modality = "prohibition"
subject = { type = "repo" }
resource = { type = "file", path = "a.rs" }
condition = { type = "file-matches-pattern", path = "a.rs", pattern = "TODO|FIXME" }
action = { type = "present" }
"#;
        assert!(load_policy_str(doc, PolicyFormat::Toml).is_ok());
    }

    #[test]
    fn test_modify_rules_still_reserved() {
        let doc = r#"
schema_version = { major = 0, minor = 1 }
id = "t"
version = { major = 1, minor = 0 }
rules = []

[[overlays]]
id = "o"
applies_to = []

[[overlays.effects]]
type = "modify-rules"
ids = ["whatever"]
"#;
        let err = load_policy_str(doc, PolicyFormat::Toml).unwrap_err();
        assert!(matches!(err, SchemaError::ReservedOverlayEffect { .. }));
    }

    #[test]
    fn test_json_round_trip() {
        let policy = builtin_repo_hygiene();
        let json = serde_json::to_string_pretty(&policy).unwrap();
        let reloaded = load_policy_str(&json, PolicyFormat::Json).unwrap();
        assert_eq!(policy, reloaded);
    }

    #[test]
    fn test_builtin_docs_only_loads_and_round_trips() {
        let policy = builtin_docs_only();
        assert_eq!(policy.schema_version, SCHEMA_VERSION);
        assert!(policy.needs_deed());
        assert!(!builtin_repo_hygiene().needs_deed());
        let json = serde_json::to_string(&policy).unwrap();
        assert_eq!(load_policy_str(&json, PolicyFormat::Json).unwrap(), policy);
    }

    fn doc(schema_minor: u32, condition: &str, resource: &str) -> String {
        format!(
            r#"
schema_version = {{ major = 0, minor = {schema_minor} }}
id = "t"
version = {{ major = 1, minor = 0 }}

[[rules]]
id = "r"
modality = "prohibition"
subject = {{ type = "file-pattern", patterns = ["**/*.rs"] }}
resource = {resource}
condition = {condition}
action = {{ type = "present" }}
"#
        )
    }

    #[test]
    fn test_0_2_constructs_refused_in_0_1_document() {
        let file = r#"{ type = "file", path = "x" }"#;
        let subj = r#"{ type = "subject-file" }"#;
        for (cond, res) in [
            (
                r#"{ type = "deed-archetype-is", archetype = "docs" }"#,
                file,
            ),
            (
                r#"{ type = "not", of = { type = "in-declared-workspace" } }"#,
                file,
            ),
            (
                r#"{ type = "all", of = [{ type = "subject-path-matches", patterns = ["a/**"] }] }"#,
                file,
            ),
            (r#"{ type = "true" }"#, subj),
        ] {
            let err = load_policy_str(&doc(1, cond, res), PolicyFormat::Toml).unwrap_err();
            assert!(
                matches!(err, SchemaError::ConstructNeedsSchema { .. }),
                "{cond} {res}: {err}"
            );
            // Control: the same document at 0.2 loads.
            assert!(load_policy_str(&doc(2, cond, res), PolicyFormat::Toml).is_ok());
        }
    }

    #[test]
    fn test_future_minor_and_old_versions_refused() {
        let ok = r#"{ type = "true" }"#;
        let file = r#"{ type = "file", path = "x" }"#;
        let err = load_policy_str(&doc(4, ok, file), PolicyFormat::Toml).unwrap_err();
        assert!(matches!(err, SchemaError::UnsupportedSchemaVersion { .. }));
        let err = load_policy_str(&doc(0, ok, file), PolicyFormat::Toml).unwrap_err();
        assert!(matches!(err, SchemaError::UnsupportedSchemaVersion { .. }));
    }

    #[test]
    fn test_in_declared_tooling_needs_schema_0_3() {
        let cond = r#"{ type = "not", of = { type = "in-declared-tooling" } }"#;
        let file = r#"{ type = "file", path = "x" }"#;
        for minor in [1, 2] {
            let err = load_policy_str(&doc(minor, cond, file), PolicyFormat::Toml).unwrap_err();
            assert!(
                matches!(err, SchemaError::ConstructNeedsSchema { .. }),
                "0.{minor}: {err}"
            );
        }
        let p = load_policy_str(&doc(3, cond, file), PolicyFormat::Toml).unwrap();
        assert!(p.needs_deed());
    }

    #[test]
    fn test_requires_walk_needs_schema_0_3() {
        let ok = r#"{ type = "true" }"#;
        let file = r#"{ type = "file", path = "x" }"#;
        let with = |minor: u32, value: &str| {
            format!("{}requires_walk = \"{value}\"\n", doc(minor, ok, file))
        };
        for minor in [1, 2] {
            let err = load_policy_str(&with(minor, "deep"), PolicyFormat::Toml).unwrap_err();
            assert!(
                matches!(err, SchemaError::ConstructNeedsSchema { .. }),
                "0.{minor}: {err}"
            );
        }
        // Control: the same rule at 0.3 loads and reports its requirement.
        let p = load_policy_str(&with(3, "deep"), PolicyFormat::Toml).unwrap();
        assert_eq!(p.required_walk(), crate::facts::WalkProfile::Deep);
        // An unknown walk is a parse error, not a silent default.
        assert!(load_policy_str(&with(3, "shallow"), PolicyFormat::Toml).is_err());
        // The bundled docs-only rule requires the deep walk.
        assert_eq!(
            builtin_docs_only().required_walk(),
            crate::facts::WalkProfile::Deep
        );
        assert_eq!(
            builtin_repo_hygiene().required_walk(),
            crate::facts::WalkProfile::Standard
        );
    }

    #[test]
    fn test_malformed_exclusion_glob_refused() {
        let cond =
            r#"{ type = "not", of = { type = "subject-path-matches", patterns = ["a/[**"] } }"#;
        let file = r#"{ type = "file", path = "x" }"#;
        let err = load_policy_str(&doc(2, cond, file), PolicyFormat::Toml).unwrap_err();
        assert!(matches!(err, SchemaError::InvalidGlob { .. }), "{err}");
    }
}
