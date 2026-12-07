// SPDX-License-Identifier: MPL-2.0
// Copyright (c) Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// Deed facts — typed extraction from the canonical deed parser's AST.
//
// Plasma does not parse deeds. The canonical parser is
// metadatastician/standards `1-formats/deed/tools/deed_lint.js`, whose
// `--ast-json FILE` mode prints `{"head": STRING, "items": [ITEM…]}` for a
// deed that validates, where
//
//   ITEM  = ["field", KEYWORD, VALUE] | ["field", KEYWORD, VALUE, true]
//         | ["clause", SYMBOL, [ITEM…]]
//   VALUE = ["string" | "symbol" | "integer" | "boolean" | "uuid"
//            | "uuid5" | "uuid8", STRING]
//         | ["quoted", VALUE] | ["list", [VALUE…]]
//
// This module reads that JSON and nothing else. It is pure: a function of
// the input string, no IO, no clock. Any shape outside the grammar above,
// and any deed-level fact that is present but ill-typed, is a typed
// `DeedAstError` — never ignored. Comments are separators in the deed
// grammar, so they cannot appear in the AST: a `:archetype` that appears
// only inside a comment is, by construction, not declared.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// The deed head a provisioning deed carries (`provisioning_praxis.deed`).
pub const PROVISIONING_HEAD: &str = "praxis-deed";

/// Errors produced while reading a deed AST. Each is a refusal: the caller
/// must not evaluate deed-conditioned rules without deed facts.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DeedAstError {
    #[error("deed AST is not JSON: {0}")]
    NotJson(String),
    #[error("deed AST: {0}")]
    Shape(String),
    #[error("deed AST: head is {found:?}, expected {expected:?} (a provisioning deed)")]
    WrongHead { found: String, expected: String },
    #[error("deed AST: top-level :{0} appears more than once")]
    DuplicateField(String),
    #[error("deed AST: (workspaces …) clause appears more than once")]
    DuplicateWorkspaces,
    #[error("deed AST: :{field} must be a string, got {found}")]
    NotAString { field: String, found: String },
    #[error("deed AST: (workspaces …) may contain only (workspace …) clauses, got {0}")]
    UnexpectedInWorkspaces(String),
    #[error("deed AST: (workspace …) {0}")]
    BadWorkspace(String),
    #[error("deed AST: workspace path {path:?} is invalid: {reason}")]
    BadWorkspacePath { path: String, reason: String },
    #[error("deed AST: workspace path {0:?} is declared more than once")]
    DuplicateWorkspace(String),
    #[error("deed AST: (tooling …) {0}")]
    BadTooling(String),
    #[error("deed AST: tooling :check {0:?} is unknown (expected \"shell\" or \"js\")")]
    UnknownToolingCheck(String),
}

/// One declared sub-workspace: a repository-relative directory, normalised
/// (no leading `/`, no trailing `/`, no `.`/`..`/empty component).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Workspace {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archetype: Option<String>,
}

/// Facts read from a provisioning deed's AST.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeedFacts {
    /// The top-level `:archetype` string; `None` when not declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archetype: Option<String>,
    /// Declared sub-workspaces, sorted by path (deterministic).
    #[serde(default)]
    pub workspaces: Vec<Workspace>,
    /// Declared tooling sets, sorted (deterministic). Tooling is not
    /// product: files it covers are outside the docs-only claim. Plasma does
    /// not run the tooling checkers. Omitted from output when empty, so a
    /// deed without tooling serializes as before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tooling: Vec<ToolingSet>,
}

/// Which checker owns a tooling set (run by the template's tooling gate,
/// not by plasma).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ToolingCheck {
    Shell,
    Js,
}

/// One declared tooling set: repository-relative globs and their checker.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ToolingSet {
    /// Globs, in declaration order; each compiles and is relative.
    pub paths: Vec<String>,
    pub check: ToolingCheck,
}

impl DeedFacts {
    /// Whether `path` (repository-relative, `/`-separated) lies at or under
    /// a declared workspace directory. Component-wise: workspace `a/b`
    /// covers `a/b/x` but not `a/bc/x`.
    pub fn in_workspace(&self, path: &str) -> bool {
        self.workspaces.iter().any(|w| path_under(path, &w.path))
    }

    /// Whether `path` matches a glob of any declared tooling set.
    pub fn in_tooling(&self, path: &str) -> bool {
        self.tooling
            .iter()
            .flat_map(|s| &s.paths)
            .any(|g| crate::eval::glob_matches_strict(g, path))
    }
}

/// `path` equals `dir` or starts with `dir` followed by `/`.
pub(crate) fn path_under(path: &str, dir: &str) -> bool {
    match path.strip_prefix(dir) {
        Some(rest) => rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

fn shape(msg: impl Into<String>) -> DeedAstError {
    DeedAstError::Shape(msg.into())
}

/// A JSON value's kind, for error messages.
fn kind(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(_) => "boolean".into(),
        Value::Number(_) => "number".into(),
        Value::String(_) => "JSON string".into(),
        Value::Array(a) => match a.first().and_then(Value::as_str) {
            Some(tag) => format!("{tag} value"),
            None => "array".into(),
        },
        Value::Object(_) => "object".into(),
    }
}

/// A typed deed value (the grammar's VALUE).
#[derive(Debug, Clone, PartialEq, Eq)]
enum DeedValue {
    Atom { tag: String, text: String },
    Quoted(Box<DeedValue>),
    List(Vec<DeedValue>),
}

impl DeedValue {
    fn describe(&self) -> String {
        match self {
            DeedValue::Atom { tag, .. } => tag.clone(),
            DeedValue::Quoted(_) => "quoted".into(),
            DeedValue::List(_) => "list".into(),
        }
    }
}

/// A typed deed item (the grammar's ITEM).
#[derive(Debug, Clone, PartialEq, Eq)]
enum DeedItem {
    Field { key: String, value: DeedValue },
    Clause { head: String, items: Vec<DeedItem> },
}

const ATOM_TAGS: [&str; 7] = [
    "string", "symbol", "integer", "boolean", "uuid", "uuid5", "uuid8",
];

fn read_value(v: &Value) -> Result<DeedValue, DeedAstError> {
    let arr = v
        .as_array()
        .ok_or_else(|| shape(format!("value must be an array, got {}", kind(v))))?;
    let tag = arr
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| shape("value must start with a string tag"))?;
    if arr.len() != 2 {
        return Err(shape(format!(
            "{tag} value must have exactly 2 elements, got {}",
            arr.len()
        )));
    }
    match tag {
        t if ATOM_TAGS.contains(&t) => {
            let text = arr[1]
                .as_str()
                .ok_or_else(|| shape(format!("{tag} value payload must be a JSON string")))?;
            Ok(DeedValue::Atom {
                tag: tag.to_string(),
                text: text.to_string(),
            })
        }
        "quoted" => Ok(DeedValue::Quoted(Box::new(read_value(&arr[1])?))),
        "list" => {
            let items = arr[1]
                .as_array()
                .ok_or_else(|| shape("list value payload must be an array"))?;
            Ok(DeedValue::List(
                items.iter().map(read_value).collect::<Result<_, _>>()?,
            ))
        }
        other => Err(shape(format!("unknown value tag {other:?}"))),
    }
}

fn read_item(v: &Value) -> Result<DeedItem, DeedAstError> {
    let arr = v
        .as_array()
        .ok_or_else(|| shape(format!("item must be an array, got {}", kind(v))))?;
    let tag = arr
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| shape("item must start with \"field\" or \"clause\""))?;
    let name = arr
        .get(1)
        .and_then(Value::as_str)
        .ok_or_else(|| shape(format!("{tag} item must have a string name")))?;
    match tag {
        "field" => {
            // ["field", kw, value] or ["field", kw, value, true] (a bang).
            match arr.len() {
                3 => {}
                4 if arr[3] == Value::Bool(true) => {}
                n => {
                    return Err(shape(format!(
                        "field :{name} must have 3 elements (or 4 ending in true), got {n}"
                    )))
                }
            }
            Ok(DeedItem::Field {
                key: name.to_string(),
                value: read_value(&arr[2])?,
            })
        }
        "clause" => {
            if arr.len() != 3 {
                return Err(shape(format!(
                    "clause ({name} …) must have exactly 3 elements, got {}",
                    arr.len()
                )));
            }
            let items = arr[2]
                .as_array()
                .ok_or_else(|| shape(format!("clause ({name} …) items must be an array")))?;
            Ok(DeedItem::Clause {
                head: name.to_string(),
                items: items.iter().map(read_item).collect::<Result<_, _>>()?,
            })
        }
        other => Err(shape(format!("unknown item tag {other:?}"))),
    }
}

fn string_of(field: &str, value: &DeedValue) -> Result<String, DeedAstError> {
    match value {
        DeedValue::Atom { tag, text } if tag == "string" => Ok(text.clone()),
        other => Err(DeedAstError::NotAString {
            field: field.to_string(),
            found: other.describe(),
        }),
    }
}

/// Normalise and check a workspace path: relative, `/`-separated, at least
/// one component, no `.`/`..`/empty components. One trailing `/` is allowed
/// and stripped. The whole tree (`.`) is not a workspace: declaring it would
/// make the docs-only claim vacuous, so it is refused.
fn normalise_workspace_path(raw: &str) -> Result<String, DeedAstError> {
    let bad = |reason: &str| DeedAstError::BadWorkspacePath {
        path: raw.to_string(),
        reason: reason.to_string(),
    };
    if raw.starts_with('/') {
        return Err(bad("must be relative to the repository root"));
    }
    if raw.contains('\\') {
        return Err(bad("must be /-separated"));
    }
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    if trimmed.is_empty() {
        return Err(bad("must name a directory"));
    }
    for comp in trimmed.split('/') {
        match comp {
            "" => return Err(bad("has an empty component")),
            "." | ".." => return Err(bad("may not contain . or .. components")),
            _ => {}
        }
    }
    Ok(trimmed.to_string())
}

fn read_workspace(items: &[DeedItem]) -> Result<Workspace, DeedAstError> {
    let mut path = None;
    let mut archetype = None;
    for item in items {
        match item {
            DeedItem::Field { key, value } if key == "path" => {
                if path.is_some() {
                    return Err(DeedAstError::BadWorkspace(":path appears twice".into()));
                }
                path = Some(normalise_workspace_path(&string_of("path", value)?)?);
            }
            DeedItem::Field { key, value } if key == "archetype" => {
                if archetype.is_some() {
                    return Err(DeedAstError::BadWorkspace(
                        ":archetype appears twice".into(),
                    ));
                }
                archetype = Some(string_of("archetype", value)?);
            }
            DeedItem::Field { key, .. } => {
                return Err(DeedAstError::BadWorkspace(format!(
                    "has unknown field :{key}"
                )))
            }
            DeedItem::Clause { head, .. } => {
                return Err(DeedAstError::BadWorkspace(format!(
                    "may not contain a ({head} …) clause"
                )))
            }
        }
    }
    let path = path.ok_or_else(|| DeedAstError::BadWorkspace("has no :path".into()))?;
    Ok(Workspace { path, archetype })
}

/// Check one tooling glob: non-empty, relative, `/`-separated, no `.`/`..`
/// component, and it compiles.
fn check_tooling_glob(g: &str) -> Result<(), DeedAstError> {
    let bad = |why: &str| DeedAstError::BadTooling(format!(":paths glob {g:?} {why}"));
    if g.is_empty() {
        return Err(bad("is empty"));
    }
    if g.starts_with('/') {
        return Err(bad("must be relative to the repository root"));
    }
    if g.contains('\\') {
        return Err(bad("must be /-separated"));
    }
    if g.split('/').any(|c| c == "." || c == ".." || c.is_empty()) {
        return Err(bad("may not contain an empty, . or .. component"));
    }
    glob::Pattern::new(g).map_err(|e| bad(&format!("does not compile: {e}")))?;
    Ok(())
}

/// Read `(set :paths ("glob" …) :check "shell"|"js")`.
fn read_tooling_set(items: &[DeedItem]) -> Result<ToolingSet, DeedAstError> {
    let mut paths = None;
    let mut check = None;
    for item in items {
        match item {
            DeedItem::Field { key, value } if key == "paths" => {
                if paths.is_some() {
                    return Err(DeedAstError::BadTooling(
                        "(set …) :paths appears twice".into(),
                    ));
                }
                let DeedValue::List(vals) = value else {
                    return Err(DeedAstError::BadTooling(format!(
                        "(set …) :paths must be a list of strings, got {}",
                        value.describe()
                    )));
                };
                if vals.is_empty() {
                    return Err(DeedAstError::BadTooling("(set …) :paths is empty".into()));
                }
                let mut globs = Vec::with_capacity(vals.len());
                for v in vals {
                    let g = string_of("paths", v)?;
                    check_tooling_glob(&g)?;
                    globs.push(g);
                }
                paths = Some(globs);
            }
            DeedItem::Field { key, value } if key == "check" => {
                if check.is_some() {
                    return Err(DeedAstError::BadTooling(
                        "(set …) :check appears twice".into(),
                    ));
                }
                check = Some(match string_of("check", value)?.as_str() {
                    "shell" => ToolingCheck::Shell,
                    "js" => ToolingCheck::Js,
                    other => return Err(DeedAstError::UnknownToolingCheck(other.to_string())),
                });
            }
            DeedItem::Field { key, .. } => {
                return Err(DeedAstError::BadTooling(format!(
                    "(set …) has unknown field :{key}"
                )))
            }
            DeedItem::Clause { head, .. } => {
                return Err(DeedAstError::BadTooling(format!(
                    "(set …) may not contain a ({head} …) clause"
                )))
            }
        }
    }
    Ok(ToolingSet {
        paths: paths.ok_or_else(|| DeedAstError::BadTooling("(set …) has no :paths".into()))?,
        check: check.ok_or_else(|| DeedAstError::BadTooling("(set …) has no :check".into()))?,
    })
}

/// Read deed facts from `deed_lint.js --ast-json` output. Pure and total:
/// returns facts or a typed error for every input.
pub fn parse_deed_ast(json: &str) -> Result<DeedFacts, DeedAstError> {
    let root: Value =
        serde_json::from_str(json).map_err(|e| DeedAstError::NotJson(e.to_string()))?;
    let obj = root
        .as_object()
        .ok_or_else(|| shape(format!("top level must be an object, got {}", kind(&root))))?;
    for key in obj.keys() {
        if key != "head" && key != "items" {
            return Err(shape(format!("unexpected top-level key {key:?}")));
        }
    }
    let head = obj
        .get("head")
        .and_then(Value::as_str)
        .ok_or_else(|| shape("missing string \"head\""))?;
    if head != PROVISIONING_HEAD {
        return Err(DeedAstError::WrongHead {
            found: head.to_string(),
            expected: PROVISIONING_HEAD.to_string(),
        });
    }
    let items = obj
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| shape("missing array \"items\""))?
        .iter()
        .map(read_item)
        .collect::<Result<Vec<_>, _>>()?;

    let mut facts = DeedFacts::default();
    let mut saw_workspaces = false;
    let mut saw_tooling = false;
    for item in &items {
        match item {
            DeedItem::Field { key, value } if key == "archetype" => {
                if facts.archetype.is_some() {
                    return Err(DeedAstError::DuplicateField("archetype".into()));
                }
                facts.archetype = Some(string_of("archetype", value)?);
            }
            DeedItem::Clause { head, items } if head == "workspaces" => {
                if saw_workspaces {
                    return Err(DeedAstError::DuplicateWorkspaces);
                }
                saw_workspaces = true;
                for ws in items {
                    match ws {
                        DeedItem::Clause { head, items } if head == "workspace" => {
                            facts.workspaces.push(read_workspace(items)?);
                        }
                        DeedItem::Clause { head, .. } => {
                            return Err(DeedAstError::UnexpectedInWorkspaces(format!("({head} …)")))
                        }
                        DeedItem::Field { key, .. } => {
                            return Err(DeedAstError::UnexpectedInWorkspaces(format!(":{key}")))
                        }
                    }
                }
            }
            DeedItem::Clause { head, items } if head == "tooling" => {
                if saw_tooling {
                    return Err(DeedAstError::BadTooling(
                        "(tooling …) clause appears more than once".into(),
                    ));
                }
                saw_tooling = true;
                for set in items {
                    match set {
                        DeedItem::Clause { head, items } if head == "set" => {
                            facts.tooling.push(read_tooling_set(items)?);
                        }
                        DeedItem::Clause { head, .. } => {
                            return Err(DeedAstError::BadTooling(format!(
                                "(tooling …) may contain only (set …) clauses, got ({head} …)"
                            )))
                        }
                        DeedItem::Field { key, .. } => {
                            return Err(DeedAstError::BadTooling(format!(
                                "(tooling …) may contain only (set …) clauses, got :{key}"
                            )))
                        }
                    }
                }
            }
            // Other fields and clauses belong to other consumers
            // (provision-lib.sh); they were shape-checked above.
            _ => {}
        }
    }
    facts.tooling.sort();
    facts.workspaces.sort();
    for pair in facts.workspaces.windows(2) {
        if pair[0].path == pair[1].path {
            return Err(DeedAstError::DuplicateWorkspace(pair[0].path.clone()));
        }
    }
    Ok(facts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(json: &str) -> DeedFacts {
        parse_deed_ast(json).unwrap()
    }

    #[test]
    fn archetype_and_workspaces() {
        let f = ok(r#"{"head":"praxis-deed","items":[
            ["field","schema-version",["string","1.0.0"]],
            ["field","archetype",["string","docs"]],
            ["clause","workspaces",[
              ["clause","workspace",[["field","path",["string","tools/b/"]],["field","archetype",["string","tool"]]]],
              ["clause","workspace",[["field","path",["string","a"]]]]]]]}"#);
        assert_eq!(f.archetype.as_deref(), Some("docs"));
        assert_eq!(
            f.workspaces,
            vec![
                Workspace {
                    path: "a".into(),
                    archetype: None
                },
                Workspace {
                    path: "tools/b".into(),
                    archetype: Some("tool".into())
                },
            ]
        );
        assert!(f.in_workspace("a/x.rs"));
        assert!(f.in_workspace("tools/b/c/Cargo.toml"));
        assert!(!f.in_workspace("tools/bc/x.rs"));
        assert!(!f.in_workspace("ab/x.rs"));
    }

    #[test]
    fn absent_archetype_is_none() {
        let f =
            ok(r#"{"head":"praxis-deed","items":[["field","schema-version",["string","1.0.0"]]]}"#);
        assert_eq!(f, DeedFacts::default());
    }

    #[test]
    fn bang_field_accepted() {
        ok(r#"{"head":"praxis-deed","items":[["field","id",["string","x"],true]]}"#);
    }

    type Case = (&'static str, fn(&DeedAstError) -> bool);

    #[test]
    fn errors_are_typed() {
        let cases: &[Case] = &[
            ("not json", |e| matches!(e, DeedAstError::NotJson(_))),
            ("[]", |e| matches!(e, DeedAstError::Shape(_))),
            (r#"{"head":"praxis-deed"}"#, |e| {
                matches!(e, DeedAstError::Shape(_))
            }),
            (r#"{"head":"praxis-deed","items":[],"x":1}"#, |e| {
                matches!(e, DeedAstError::Shape(_))
            }),
            (r#"{"head":"repo-deed","items":[]}"#, |e| {
                matches!(e, DeedAstError::WrongHead { .. })
            }),
            (
                r#"{"head":"praxis-deed","items":[["field","archetype",["symbol","docs"]]]}"#,
                |e| matches!(e, DeedAstError::NotAString { .. }),
            ),
            (
                r#"{"head":"praxis-deed","items":[["field","archetype",["string","docs"]],["field","archetype",["string","app"]]]}"#,
                |e| matches!(e, DeedAstError::DuplicateField(_)),
            ),
            (
                r#"{"head":"praxis-deed","items":[["field","x",["mystery","y"]]]}"#,
                |e| matches!(e, DeedAstError::Shape(_)),
            ),
            (
                r#"{"head":"praxis-deed","items":[["field","x",["string","y"],false]]}"#,
                |e| matches!(e, DeedAstError::Shape(_)),
            ),
            (
                r#"{"head":"praxis-deed","items":[["clause","workspaces",[["field","path",["string","a"]]]]]}"#,
                |e| matches!(e, DeedAstError::UnexpectedInWorkspaces(_)),
            ),
            (
                r#"{"head":"praxis-deed","items":[["clause","workspaces",[["clause","workspace",[]]]]]}"#,
                |e| matches!(e, DeedAstError::BadWorkspace(_)),
            ),
            (
                r#"{"head":"praxis-deed","items":[["clause","workspaces",[["clause","workspace",[["field","path",["string","../x"]]]]]]]}"#,
                |e| matches!(e, DeedAstError::BadWorkspacePath { .. }),
            ),
            (
                r#"{"head":"praxis-deed","items":[["clause","workspaces",[["clause","workspace",[["field","path",["string","."]]]]]]]}"#,
                |e| matches!(e, DeedAstError::BadWorkspacePath { .. }),
            ),
            (
                r#"{"head":"praxis-deed","items":[["clause","workspaces",[["clause","workspace",[["field","path",["string","/abs"]]]]]]]}"#,
                |e| matches!(e, DeedAstError::BadWorkspacePath { .. }),
            ),
            (
                r#"{"head":"praxis-deed","items":[["clause","workspaces",[
                 ["clause","workspace",[["field","path",["string","a"]]]],
                 ["clause","workspace",[["field","path",["string","a/"]]]]]]]}"#,
                |e| matches!(e, DeedAstError::DuplicateWorkspace(_)),
            ),
            (
                r#"{"head":"praxis-deed","items":[["clause","workspaces",[]],["clause","workspaces",[]]]}"#,
                |e| matches!(e, DeedAstError::DuplicateWorkspaces),
            ),
        ];
        for (input, pred) in cases {
            let err = parse_deed_ast(input).expect_err(input);
            assert!(pred(&err), "{input}: wrong error {err:?}");
        }
    }

    #[test]
    fn deterministic_regardless_of_declaration_order() {
        let a = ok(r#"{"head":"praxis-deed","items":[["clause","workspaces",[
            ["clause","workspace",[["field","path",["string","b"]]]],
            ["clause","workspace",[["field","path",["string","a"]]]]]]]}"#);
        let b = ok(r#"{"head":"praxis-deed","items":[["clause","workspaces",[
            ["clause","workspace",[["field","path",["string","a"]]]],
            ["clause","workspace",[["field","path",["string","b"]]]]]]]}"#);
        assert_eq!(a, b);
    }

    fn tooling(sets: &str) -> Result<DeedFacts, DeedAstError> {
        parse_deed_ast(&format!(
            r#"{{"head":"praxis-deed","items":[["clause","tooling",[{sets}]]]}}"#
        ))
    }

    fn set(paths: &str, check: &str) -> String {
        format!(
            r#"["clause","set",[["field","paths",["list",[{paths}]]],["field","check",["string","{check}"]]]]"#
        )
    }

    #[test]
    fn tooling_sets_parse_and_sort() {
        let f = tooling(&format!(
            "{},{}",
            set(r#"["string","tools/*.mjs"]"#, "js"),
            set(r#"["string","scripts/**/*.sh"],["string","a.sh"]"#, "shell")
        ))
        .unwrap();
        assert_eq!(f.tooling.len(), 2);
        // Sorted, so declaration order does not change the facts.
        assert_eq!(f.tooling[0].paths, ["scripts/**/*.sh", "a.sh"]);
        assert_eq!(f.tooling[0].check, ToolingCheck::Shell);
        assert!(f.in_tooling("scripts/x/y.sh"));
        assert!(f.in_tooling("a.sh"));
        assert!(f.in_tooling("tools/g.mjs"));
        assert!(!f.in_tooling("tools/sub/g.mjs"));
        assert!(!f.in_tooling("b.sh"));
        // An absent clause and an empty one both mean no tooling, and an
        // empty list is not serialized.
        let none = parse_deed_ast(r#"{"head":"praxis-deed","items":[]}"#).unwrap();
        assert!(none.tooling.is_empty());
        assert!(!serde_json::to_string(&none).unwrap().contains("tooling"));
        assert!(tooling("").unwrap().tooling.is_empty());
    }

    #[test]
    fn tooling_errors_are_typed() {
        let unknown = tooling(&set(r#"["string","x.py"]"#, "python")).unwrap_err();
        assert_eq!(unknown, DeedAstError::UnknownToolingCheck("python".into()));
        let bad = |sets: &str| match tooling(sets) {
            Err(DeedAstError::BadTooling(_)) | Err(DeedAstError::NotAString { .. }) => {}
            other => panic!("{sets}: expected a tooling error, got {other:?}"),
        };
        bad(&set("", "shell")); // empty :paths
        bad(&set(r#"["string","/abs/*.sh"]"#, "shell"));
        bad(&set(r#"["string","../x.sh"]"#, "shell"));
        bad(&set(r#"["string","a//b.sh"]"#, "shell"));
        bad(&set(r#"["string","a/[.sh"]"#, "shell"));
        bad(&set(r#"["string",""]"#, "shell"));
        bad(&set(r#"["symbol","x"]"#, "shell")); // non-string element
        bad(
            r#"["clause","set",[["field","paths",["string","x.sh"]],["field","check",["string","shell"]]]]"#,
        );
        bad(r#"["clause","set",[["field","check",["string","shell"]]]]"#);
        bad(r#"["clause","set",[["field","paths",["list",[["string","x.sh"]]]]]]"#);
        bad(
            r#"["clause","set",[["field","paths",["list",[["string","x.sh"]]]],["field","check",["string","shell"]],["field","extra",["string","y"]]]]"#,
        );
        bad(
            r#"["clause","set",[["field","paths",["list",[["string","x.sh"]]]],["field","check",["string","shell"]],["field","check",["string","js"]]]]"#,
        );
        bad(r#"["clause","other",[]]"#);
        bad(r#"["field","paths",["string","x"]]"#);
        let twice = parse_deed_ast(
            r#"{"head":"praxis-deed","items":[["clause","tooling",[]],["clause","tooling",[]]]}"#,
        );
        assert!(matches!(twice, Err(DeedAstError::BadTooling(_))));
    }
}
