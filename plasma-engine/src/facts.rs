// SPDX-License-Identifier: MPL-2.0
// Copyright (c) Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// Fact collection — the only impure module in this crate.
//
// Everything the evaluator may know about a repository flows through the
// FactSet collected here. Collection rules (walk order, skip list, header
// window) are pinned in docs/engine-v0-design.adoc so an independent
// implementation can reproduce identical facts. All collections are
// BTree-ordered so downstream evaluation is deterministic.

use crate::deed::DeedFacts;
use plasma_parser::audit::header::{extract_spdx_raw_from_content, is_auditable, is_prose};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use thiserror::Error;

/// Errors produced during fact collection.
#[derive(Debug, Error)]
pub enum FactError {
    #[error("path does not exist: {0}")]
    MissingRoot(String),
    #[error("io error while collecting facts: {0}")]
    Io(#[from] std::io::Error),
    #[error("deep walk could not read part of the tree: {0}")]
    Walk(String),
}

/// Git facts read directly from `.git/HEAD` (no subprocess).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitFacts {
    pub is_repo: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_ref: Option<String>,
}

/// Largest file whose contents are collected (bytes). Bigger text files
/// are treated as if absent from `file_contents`.
pub const MAX_CONTENT_BYTES: u64 = 1024 * 1024;

/// Options controlling what a collection includes.
#[derive(Debug, Clone, Copy, Default)]
pub struct CollectOptions {
    /// Also read text-file contents into `file_contents` (for
    /// content-aware conditions like `file-matches-pattern`). Off by
    /// default so the standard snapshot stays lean.
    pub contents: bool,
    /// Also record SPDX headers of prose files (`.adoc`, `.md`) in
    /// `spdx_headers`. Off by default so the standard snapshot is unchanged.
    pub prose_headers: bool,
    /// Which walk to run. `Standard` (the default) is the pinned v0 walk;
    /// `Deep` skips only the names in [`DEEP_SKIP`] and is recorded in the
    /// snapshot's `coverage`.
    pub walk: WalkProfile,
}

/// Names the deep walk skips, at any depth: exactly the estate shell
/// check's skip set. Sorted.
pub const DEEP_SKIP: [&str; 5] = [".git", "node_modules", "target", "third_party", "vendor"];

/// Names the standard walk skips, at any depth, besides every name that
/// starts with `.` (recorded as the pattern `.*`). Sorted.
pub const STANDARD_SKIP: [&str; 5] = ["_build", "deps", "node_modules", "target", "vendor"];

/// How much of the tree a fact collection walked. Ordered by coverage:
/// `Standard < Deep`, and a rule that requires a profile is satisfied by
/// that profile or a stronger one.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum WalkProfile {
    /// The pinned v0 walk: skips every dot-entry plus [`STANDARD_SKIP`].
    #[default]
    Standard,
    /// Skips only [`DEEP_SKIP`]; IO errors during the walk are errors, so a
    /// deep snapshot never silently covers less than it claims.
    Deep,
}

impl WalkProfile {
    /// Whether the walk skips an entry with this name (at any depth).
    pub fn skips(self, name: &str) -> bool {
        match self {
            WalkProfile::Standard => name.starts_with('.') || STANDARD_SKIP.contains(&name),
            WalkProfile::Deep => DEEP_SKIP.contains(&name),
        }
    }

    /// The skip set as recorded in [`Coverage::skipped`], sorted.
    pub fn skipped(self) -> Vec<String> {
        let mut v: Vec<String> = match self {
            WalkProfile::Standard => std::iter::once(".*")
                .chain(STANDARD_SKIP)
                .map(str::to_string)
                .collect(),
            WalkProfile::Deep => DEEP_SKIP.iter().map(ToString::to_string).collect(),
        };
        v.sort();
        v
    }
}

impl std::fmt::Display for WalkProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalkProfile::Standard => write!(f, "standard"),
            WalkProfile::Deep => write!(f, "deep"),
        }
    }
}

/// What a snapshot's walk covered: the profile and its exact skip set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub walk: WalkProfile,
    /// Entry names skipped at any depth (`.*` = every dot-entry), sorted.
    pub skipped: Vec<String>,
}

impl Coverage {
    pub fn of(walk: WalkProfile) -> Coverage {
        Coverage {
            walk,
            skipped: walk.skipped(),
        }
    }
}

/// A deterministic snapshot of repository state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactSet {
    /// Repository root as given by the caller.
    pub root: String,
    /// All regular files, relative to root, '/'-separated, sorted.
    pub files: BTreeSet<String>,
    /// Raw SPDX header expression per auditable file (None = no header).
    pub spdx_headers: BTreeMap<String, Option<String>>,
    /// Governance metadata: v0 collects `version` from Cargo.toml when present.
    pub metadata: BTreeMap<String, String>,
    pub git: GitFacts,
    /// Text-file contents, present only when collected with
    /// `CollectOptions { contents: true }`. Omitted from serialized output
    /// when empty, so the default snapshot is unchanged (an additive field
    /// per docs/interchange-contracts.adoc). Only valid-UTF-8 files at most
    /// [`MAX_CONTENT_BYTES`] are included.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub file_contents: BTreeMap<String, String>,
    /// Facts read from the provisioning deed's AST (`plasma facts
    /// --deed-ast`). Not collected from the tree: plasma does not parse
    /// deeds. Omitted from serialized output when absent, so the default
    /// snapshot is byte-identical to before this field existed (additive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deed: Option<DeedFacts>,
    /// The walk this snapshot covered. Recorded only for a walk other than
    /// the standard one, and omitted otherwise, so the default snapshot is
    /// byte-identical to before this field existed (additive). Absent means
    /// the standard walk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<Coverage>,
}

impl FactSet {
    /// The walk profile this snapshot covered (absent coverage = standard).
    pub fn walk(&self) -> WalkProfile {
        self.coverage
            .as_ref()
            .map(|c| c.walk)
            .unwrap_or(WalkProfile::Standard)
    }
}

/// Collect a lean [`FactSet`] from a repository tree (no file contents).
pub fn collect(root: &Path) -> Result<FactSet, FactError> {
    collect_opts(root, &CollectOptions::default())
}

/// Every regular file the walk reaches, with its relative `/`-separated
/// path, in walk order. The standard walk keeps its v0 behaviour
/// (unreadable entries are dropped); the deep walk refuses, since its
/// coverage claim would otherwise be false.
fn walk_files(
    root: &Path,
    walk: WalkProfile,
) -> Result<Vec<(walkdir::DirEntry, String)>, FactError> {
    let mut out = Vec::new();
    // Never skip the root itself, whatever it is named.
    let walker = walkdir::WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !walk.skips(e.file_name().to_str().unwrap_or("")));
    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(err) if walk == WalkProfile::Deep => return Err(FactError::Walk(err.to_string())),
            Err(_) => continue,
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let rel_str = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        if !rel_str.is_empty() {
            out.push((entry, rel_str));
        }
    }
    Ok(out)
}

/// Record one file's SPDX header and/or contents, reading it at most once.
fn record_file(
    entry: &walkdir::DirEntry,
    rel_str: &str,
    opts: &CollectOptions,
    spdx_headers: &mut BTreeMap<String, Option<String>>,
    file_contents: &mut BTreeMap<String, String>,
) {
    let ext = entry
        .path()
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    let auditable = is_auditable(ext) || (opts.prose_headers && is_prose(ext));
    let want_content =
        opts.contents && entry.metadata().map(|m| m.len()).unwrap_or(u64::MAX) <= MAX_CONTENT_BYTES;
    if !auditable && !want_content {
        return;
    }
    match fs::read_to_string(entry.path()) {
        Ok(content) => {
            if auditable {
                spdx_headers.insert(rel_str.to_string(), extract_spdx_raw_from_content(&content));
            }
            if want_content {
                file_contents.insert(rel_str.to_string(), content);
            }
        }
        // Unreadable/binary auditable file: header absent.
        Err(_) if auditable => {
            spdx_headers.insert(rel_str.to_string(), None);
        }
        Err(_) => {}
    }
}

/// Collect a [`FactSet`], optionally including text-file contents.
pub fn collect_opts(root: &Path, opts: &CollectOptions) -> Result<FactSet, FactError> {
    if !root.exists() {
        return Err(FactError::MissingRoot(root.display().to_string()));
    }

    let mut files = BTreeSet::new();
    let mut spdx_headers = BTreeMap::new();
    let mut file_contents = BTreeMap::new();

    for (entry, rel_str) in walk_files(root, opts.walk)? {
        record_file(
            &entry,
            &rel_str,
            opts,
            &mut spdx_headers,
            &mut file_contents,
        );
        files.insert(rel_str);
    }

    let mut metadata = BTreeMap::new();
    if let Ok(cargo) = fs::read_to_string(root.join("Cargo.toml")) {
        if let Some(version) = cargo_package_version(&cargo) {
            metadata.insert("version".to_string(), version);
        }
    }

    Ok(FactSet {
        root: root.display().to_string(),
        files,
        spdx_headers,
        metadata,
        git: read_git_facts(root),
        file_contents,
        deed: None,
        coverage: (opts.walk != WalkProfile::Standard).then(|| Coverage::of(opts.walk)),
    })
}

/// Extract `[package] version = "..."` from Cargo.toml content.
fn cargo_package_version(content: &str) -> Option<String> {
    let value: toml::Value = content.parse().ok()?;
    value
        .get("package")?
        .get("version")?
        .as_str()
        .map(|s| s.to_string())
}

/// Read `.git/HEAD` directly; no subprocess, no clock.
fn read_git_facts(root: &Path) -> GitFacts {
    let head_path = root.join(".git").join("HEAD");
    match fs::read_to_string(&head_path) {
        Ok(content) => {
            let head = content.trim();
            let head_ref = head
                .strip_prefix("ref: ")
                .map(|r| r.to_string())
                .or_else(|| Some(head.to_string()))
                .filter(|s| !s.is_empty());
            GitFacts {
                is_repo: true,
                head_ref,
            }
        }
        Err(_) => GitFacts::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collect_basic() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("README.md"), "# hi\n").unwrap();
        fs::write(
            dir.path().join("main.rs"),
            "// SPDX-License-Identifier: MPL-2.0\nfn main() {}\n",
        )
        .unwrap();
        fs::write(dir.path().join("plain.rs"), "fn main() {}\n").unwrap();
        fs::create_dir(dir.path().join("target")).unwrap();
        fs::write(dir.path().join("target").join("skip.rs"), "").unwrap();

        let facts = collect(dir.path()).unwrap();
        assert!(facts.files.contains("README.md"));
        assert!(facts.files.contains("main.rs"));
        assert!(!facts.files.contains("target/skip.rs"));
        assert_eq!(
            facts.spdx_headers.get("main.rs"),
            Some(&Some("MPL-2.0".to_string()))
        );
        assert_eq!(facts.spdx_headers.get("plain.rs"), Some(&None));
        // README.md is not an auditable extension.
        assert!(!facts.spdx_headers.contains_key("README.md"));
        assert!(!facts.git.is_repo);
    }

    #[test]
    fn test_prose_headers_opt_in() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("guide.adoc"),
            "// SPDX-License-Identifier: CC-BY-SA-4.0\n= Guide\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("notes.md"),
            "<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->\n# Notes\n",
        )
        .unwrap();
        fs::write(dir.path().join("bare.md"), "# Bare\n").unwrap();

        let default = collect(dir.path()).unwrap();
        assert!(!default.spdx_headers.contains_key("guide.adoc"));

        let prose = collect_opts(
            dir.path(),
            &CollectOptions {
                prose_headers: true,
                ..CollectOptions::default()
            },
        )
        .unwrap();
        let cc = Some("CC-BY-SA-4.0".to_string());
        assert_eq!(prose.spdx_headers.get("guide.adoc"), Some(&cc));
        assert_eq!(prose.spdx_headers.get("notes.md"), Some(&cc));
        assert_eq!(prose.spdx_headers.get("bare.md"), Some(&None));
    }

    #[test]
    fn test_cargo_version_metadata() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"x\"\nversion = \"1.2.3\"\n",
        )
        .unwrap();
        let facts = collect(dir.path()).unwrap();
        assert_eq!(facts.metadata.get("version"), Some(&"1.2.3".to_string()));
    }

    #[test]
    fn test_walk_profiles() {
        let dir = tempfile::tempdir().unwrap();
        for f in [
            "a.rs",
            ".tools/b.rs",
            "_build/c.rs",
            "deps/d.rs",
            "third_party/e.rs",
            "x/vendor/f.rs",
            ".git/HEAD",
        ] {
            let p = dir.path().join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "x\n").unwrap();
        }
        let standard = collect(dir.path()).unwrap();
        assert_eq!(
            standard.files.iter().collect::<Vec<_>>(),
            ["a.rs", "third_party/e.rs"]
        );
        assert_eq!(standard.coverage, None);
        assert_eq!(standard.walk(), WalkProfile::Standard);

        let deep = collect_opts(
            dir.path(),
            &CollectOptions {
                walk: WalkProfile::Deep,
                ..CollectOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            deep.files.iter().collect::<Vec<_>>(),
            [".tools/b.rs", "_build/c.rs", "a.rs", "deps/d.rs"]
        );
        assert_eq!(deep.coverage, Some(Coverage::of(WalkProfile::Deep)));
        // The deep walk sees a superset of the standard walk's files, except
        // for third_party, which only the deep walk skips.
        for f in &standard.files {
            assert!(deep.files.contains(f) || f.starts_with("third_party/"));
        }
        // Serialized coverage is additive and round-trips.
        let json = serde_json::to_string(&deep).unwrap();
        assert!(json.contains("\"coverage\""));
        assert!(!serde_json::to_string(&standard)
            .unwrap()
            .contains("coverage"));
        assert_eq!(serde_json::from_str::<FactSet>(&json).unwrap(), deep);
    }

    #[test]
    fn test_skip_sets_are_sorted_and_exact() {
        assert_eq!(
            WalkProfile::Deep.skipped(),
            [".git", "node_modules", "target", "third_party", "vendor"]
        );
        assert_eq!(
            WalkProfile::Standard.skipped(),
            [".*", "_build", "deps", "node_modules", "target", "vendor"]
        );
        assert!(WalkProfile::Standard < WalkProfile::Deep);
        assert!(WalkProfile::Deep.skips(".git"));
        assert!(!WalkProfile::Deep.skips(".github"));
        assert!(!WalkProfile::Deep.skips("third_partyx"));
        assert!(WalkProfile::Standard.skips(".github"));
    }

    #[test]
    fn test_missing_root() {
        assert!(collect(Path::new("/nonexistent/nowhere")).is_err());
    }

    #[test]
    fn test_contents_opt_in_and_serialization() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();

        // Default collection: no contents, and the field is omitted from JSON.
        let lean = collect(dir.path()).unwrap();
        assert!(lean.file_contents.is_empty());
        let json = serde_json::to_string(&lean).unwrap();
        assert!(!json.contains("file_contents"));

        // Opt-in: contents present.
        let full = collect_opts(
            dir.path(),
            &CollectOptions {
                contents: true,
                ..CollectOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            full.file_contents.get("a.rs"),
            Some(&"fn main() {}\n".to_string())
        );
        // Lean and full agree on everything except contents (round-trips as
        // the same shape the evaluator sees).
        assert_eq!(lean.files, full.files);
        assert_eq!(lean.spdx_headers, full.spdx_headers);
    }

    #[test]
    fn test_oversized_content_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let big = "x".repeat((MAX_CONTENT_BYTES as usize) + 1);
        fs::write(dir.path().join("big.txt"), &big).unwrap();
        fs::write(dir.path().join("small.txt"), "ok\n").unwrap();

        let facts = collect_opts(
            dir.path(),
            &CollectOptions {
                contents: true,
                ..CollectOptions::default()
            },
        )
        .unwrap();
        // Both files are listed…
        assert!(facts.files.contains("big.txt"));
        assert!(facts.files.contains("small.txt"));
        // …but only the small one's content is captured.
        assert!(!facts.file_contents.contains_key("big.txt"));
        assert_eq!(
            facts.file_contents.get("small.txt"),
            Some(&"ok\n".to_string())
        );
    }
}
