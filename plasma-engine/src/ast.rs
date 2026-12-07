// SPDX-License-Identifier: MPL-2.0
// Copyright (c) Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// Policy AST — typed, deontic policy representation.
//
// Transposed from docs/policy-ast-v0.1.adoc with documented divergences
// (see docs/engine-v0-design.adoc): exhibits are generalised to overlays,
// rules carry an explicit severity, and the condition vocabulary is
// license-agnostic.

use crate::{eval::glob_matches, facts::WalkProfile, finding::Severity};
use plasma_parser::audit::header::PROSE_EXTENSIONS;
use serde::{Deserialize, Serialize};

/// Schema/policy version as a major.minor pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PolicyVersion {
    pub major: u32,
    pub minor: u32,
}

impl std::fmt::Display for PolicyVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// The entity a rule is evaluated against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Subject {
    /// The repository as a whole.
    Repo,
    /// A single file by relative path.
    File { path: String },
    /// Every file matching any of the glob patterns. The `glob` crate has
    /// no brace expansion, hence a list rather than `{a,b}` syntax.
    FilePattern { patterns: Vec<String> },
    /// A release by tag. Schema-reserved: rejected by the v0 loader.
    Release { tag: String },
    /// A governance metadata field by key.
    Metadata { key: String },
}

/// The artefact checked within or about a subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Resource {
    /// A file by relative path; the path may be a glob (e.g. "LICENSE*").
    File { path: String },
    /// The SPDX header of the subject file.
    Header,
    /// A manifest file by relative path.
    Manifest { path: String },
    /// A governance metadata field by key.
    GovernanceField { key: String },
    /// The release artefact. Schema-reserved: rejected by the v0 loader.
    Release,
    /// The subject file itself (schema 0.2): exists iff the instance is a
    /// path present in the fact set. Lets a `file-pattern` rule prohibit or
    /// oblige the matched files directly.
    SubjectFile,
}

/// Composable, total predicates over the fact set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Condition {
    /// Always true (the default condition).
    True,
    /// Logical negation.
    Not { of: Box<Condition> },
    /// Logical conjunction over all sub-conditions.
    All { of: Vec<Condition> },
    /// Logical disjunction over the sub-conditions.
    Any { of: Vec<Condition> },
    /// At least one repository file matches the glob.
    RepoHasFile { path: String },
    /// The file at `path` has content matching the regex `pattern`. False
    /// when the file's content was not collected (binary, oversized, or
    /// collected without contents). The regex is validated at load.
    FileMatchesPattern { path: String, pattern: String },
    /// The subject file has an SPDX header (false for non-file subjects).
    HasSpdxHeader,
    /// The subject file's SPDX header parses and equals this expression
    /// textually after normalisation (false for non-file subjects).
    SpdxLicenseIs { expr: String },
    /// The governance metadata key is set to exactly this value
    /// (false when the key is absent).
    GovernanceFlagSet { key: String, value: String },
    /// The `version` metadata value is at least this version
    /// (false when absent or unparsable).
    VersionAtLeast { version: String },
    /// The provisioning deed's top-level `:archetype` equals this string
    /// (schema 0.2). False when no deed facts were supplied or the deed
    /// declares no archetype.
    DeedArchetypeIs { archetype: String },
    /// The subject file lies at or under a workspace directory the
    /// provisioning deed declares (schema 0.2). False for non-file subjects
    /// and when no deed facts were supplied.
    InDeclaredWorkspace,
    /// The subject file's path matches any of these globs (schema 0.2).
    /// False for non-file subjects. Combined with `not`, this is path
    /// exclusion. Globs are validated at load.
    SubjectPathMatches { patterns: Vec<String> },
    /// The subject file matches a glob of a tooling set the provisioning
    /// deed declares (schema 0.3). False for non-file subjects and when no
    /// deed facts were supplied. Tooling is not product.
    InDeclaredTooling,
}

impl Condition {
    /// Whether this condition (or a sub-condition) reads deed facts.
    pub(crate) fn reads_deed(&self) -> bool {
        match self {
            Condition::DeedArchetypeIs { .. }
            | Condition::InDeclaredWorkspace
            | Condition::InDeclaredTooling => true,
            Condition::Not { of } => of.reads_deed(),
            Condition::All { of } | Condition::Any { of } => of.iter().any(Condition::reads_deed),
            _ => false,
        }
    }

    /// The name of a schema-0.3 construct used, if any.
    pub(crate) fn schema_0_3_construct(&self) -> Option<&'static str> {
        match self {
            Condition::InDeclaredTooling => Some("condition in-declared-tooling"),
            Condition::Not { of } => of.schema_0_3_construct(),
            Condition::All { of } | Condition::Any { of } => {
                of.iter().find_map(Condition::schema_0_3_construct)
            }
            _ => None,
        }
    }

    /// The name of the earliest schema-0.2 construct used, if any.
    pub(crate) fn schema_0_2_construct(&self) -> Option<&'static str> {
        match self {
            Condition::DeedArchetypeIs { .. } => Some("condition deed-archetype-is"),
            Condition::InDeclaredWorkspace => Some("condition in-declared-workspace"),
            Condition::SubjectPathMatches { .. } => Some("condition subject-path-matches"),
            Condition::Not { of } => of.schema_0_2_construct(),
            Condition::All { of } | Condition::Any { of } => {
                of.iter().find_map(Condition::schema_0_2_construct)
            }
            _ => None,
        }
    }
}

impl Condition {
    pub(crate) fn always_true() -> Condition {
        Condition::True
    }
}

/// Deontic modality: what the rule obligates, prohibits, or permits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Modality {
    Obligation,
    Prohibition,
    Permission,
}

impl std::fmt::Display for Modality {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Modality::Obligation => write!(f, "obligation"),
            Modality::Prohibition => write!(f, "prohibition"),
            Modality::Permission => write!(f, "permission"),
        }
    }
}

/// What the rule asserts about the subject-resource pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum ActionKind {
    /// The resource must exist.
    Present,
    /// The resource must not exist.
    Absent,
    /// The resource must be structurally valid (for headers: parse as SPDX).
    Valid,
    /// Consistency with an external decision. Schema-reserved: rejected by
    /// the v0 loader.
    ConsistentWith { id: String },
}

fn default_condition() -> Condition {
    Condition::always_true()
}

fn default_severity() -> Severity {
    Severity::Error
}

/// The fundamental unit of policy: a deontic modality bound to a subject,
/// resource, condition, and action, with optional narrative provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub modality: Modality,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    pub subject: Subject,
    pub resource: Resource,
    #[serde(default = "default_condition")]
    pub condition: Condition,
    pub action: ActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The walk coverage this rule needs (schema 0.3). Collection runs the
    /// strongest walk any loaded rule requires; a snapshot that covers less
    /// is a typed error, never a silently narrower scan. `None` = standard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_walk: Option<WalkProfile>,
}

/// An overlay effect: how an overlay extends or modifies the base rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum OverlayEffect {
    /// Add rules to the effective rule set.
    AddRules { rules: Vec<Rule> },
    /// Modify existing rules by id. Schema-reserved: rejected by the loader
    /// (its diff semantics are underspecified).
    ModifyRules { ids: Vec<String> },
    /// Remove base rules with these ids from the effective set. An overlay
    /// may pair this with `add-rules` reusing an id to replace a rule.
    OverrideRules { ids: Vec<String> },
}

/// An overlay: a named, additive policy extension (the generalisation of the
/// original design's license "exhibits").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overlay {
    pub id: String,
    #[serde(default)]
    pub applies_to: Vec<String>,
    pub effects: Vec<OverlayEffect>,
}

/// A policy: versioned schema, versioned content, base rules, and overlays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Schema version this document is written against. Checked at load.
    pub schema_version: PolicyVersion,
    pub id: String,
    /// The policy's own content version.
    pub version: PolicyVersion,
    pub rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlays: Vec<Overlay>,
}

impl Policy {
    /// Whether any rule uses a `file-matches-pattern` condition, so callers
    /// know to collect file contents before evaluating.
    pub fn needs_content(&self) -> bool {
        let added = self
            .overlays
            .iter()
            .flat_map(|o| &o.effects)
            .flat_map(|e| match e {
                OverlayEffect::AddRules { rules } => rules.as_slice(),
                _ => &[],
            });
        self.rules
            .iter()
            .chain(added)
            .any(|r| condition_needs_content(&r.condition))
    }
}

impl Policy {
    /// Every rule the policy declares: base rules (overridden ones included)
    /// followed by overlay-added rules.
    fn all_rules(&self) -> impl Iterator<Item = &Rule> {
        let added = self
            .overlays
            .iter()
            .flat_map(|o| &o.effects)
            .flat_map(|e| match e {
                OverlayEffect::AddRules { rules } => rules.as_slice(),
                _ => &[],
            });
        self.rules.iter().chain(added)
    }

    /// The strongest walk any rule requires (`Standard` when none declares
    /// one). Collection must run at least this walk.
    pub fn required_walk(&self) -> WalkProfile {
        self.all_rules()
            .filter_map(|r| r.requires_walk)
            .max()
            .unwrap_or_default()
    }
}

impl Policy {
    /// Whether any effective-or-overridden rule reads provisioning-deed facts,
    /// so callers know they must supply them (or refuse) before evaluating.
    /// Without deed facts such a rule never applies, so a caller that skips
    /// this check would report a silent pass.
    pub fn needs_deed(&self) -> bool {
        let added = self
            .overlays
            .iter()
            .flat_map(|o| &o.effects)
            .flat_map(|e| match e {
                OverlayEffect::AddRules { rules } => rules.as_slice(),
                _ => &[],
            });
        self.rules
            .iter()
            .chain(added)
            .any(|r| r.condition.reads_deed())
    }
}

impl Policy {
    /// Whether any rule checks the header of a prose file (`.adoc`, `.md`),
    /// so callers know to collect prose headers before evaluating.
    pub fn needs_prose_headers(&self) -> bool {
        let added = self
            .overlays
            .iter()
            .flat_map(|o| &o.effects)
            .flat_map(|e| match e {
                OverlayEffect::AddRules { rules } => rules.as_slice(),
                _ => &[],
            });
        self.rules
            .iter()
            .chain(added)
            .filter(|r| matches!(r.resource, Resource::Header))
            .any(|r| match &r.subject {
                Subject::File { path } => is_prose_path(path),
                Subject::FilePattern { patterns } => patterns.iter().any(|p| can_match_prose(p)),
                _ => false,
            })
    }
}

fn is_prose_path(p: &str) -> bool {
    p.ends_with(".adoc") || p.ends_with(".md")
}

fn can_match_prose(pattern: &str) -> bool {
    if glob::Pattern::new(pattern).is_err() {
        return false;
    }

    // The stem and directories are unknown. The extension can start at a
    // token boundary or inside a wildcard, so test the glob tails that could
    // consume the extension, starting with the shortest.
    let mut tokens = Vec::new();
    let mut rest = pattern;
    while let Some(c) = rest.chars().next() {
        tokens.push((rest, c != '*'));
        rest = match c {
            '[' => {
                // A class may have an initial literal ']', after an optional '!'.
                let body = &rest[1..];
                let body = body.strip_prefix('!').unwrap_or(body);
                let body = body.strip_prefix(']').unwrap_or(body);
                body.split_once(']').expect("validated glob class").1
            }
            '*' if rest.starts_with("**") => {
                let tail = &rest[2..];
                tail.strip_prefix(std::path::is_separator).unwrap_or(tail)
            }
            _ => &rest[c.len_utf8()..],
        };
    }

    PROSE_EXTENSIONS.iter().any(|ext| {
        let suffix = format!(".{ext}");
        let mut required = 0;
        for &(tail, consumes_char) in tokens.iter().rev() {
            required += usize::from(consumes_char);
            if required > suffix.len() {
                break;
            }
            if glob_matches(tail, &suffix) {
                return true;
            }
        }
        false
    })
}

fn condition_needs_content(c: &Condition) -> bool {
    match c {
        Condition::FileMatchesPattern { .. } => true,
        Condition::Not { of } => condition_needs_content(of),
        Condition::All { of } | Condition::Any { of } => of.iter().any(condition_needs_content),
        _ => false,
    }
}
