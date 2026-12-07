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
}

/// Directory/file names skipped during the walk. Identical to the audit
/// CLI's skip list; pinned in the design doc.
fn skip_entry(name: &str) -> bool {
    name.starts_with('.')
        || name == "target"
        || name == "node_modules"
        || name == "vendor"
        || name == "_build"
        || name == "deps"
}

/// Collect a lean [`FactSet`] from a repository tree (no file contents).
pub fn collect(root: &Path) -> Result<FactSet, FactError> {
    collect_opts(root, &CollectOptions::default())
}

/// Collect a [`FactSet`], optionally including text-file contents.
pub fn collect_opts(root: &Path, opts: &CollectOptions) -> Result<FactSet, FactError> {
    if !root.exists() {
        return Err(FactError::MissingRoot(root.display().to_string()));
    }

    let mut files = BTreeSet::new();
    let mut spdx_headers = BTreeMap::new();
    let mut file_contents = BTreeMap::new();

    for entry in walkdir::WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| {
            // Never skip the root itself, whatever it is named.
            e.depth() == 0 || !skip_entry(e.file_name().to_str().unwrap_or(""))
        })
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let rel = match entry.path().strip_prefix(root) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let rel_str = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        if rel_str.is_empty() {
            continue;
        }

        // Read once when we need either the header or the content.
        let ext = rel.extension().and_then(|e| e.to_str()).unwrap_or("");
        let auditable = is_auditable(ext) || (opts.prose_headers && is_prose(ext));
        let want_content = opts.contents
            && entry.metadata().map(|m| m.len()).unwrap_or(u64::MAX) <= MAX_CONTENT_BYTES;

        if auditable || want_content {
            if let Ok(content) = fs::read_to_string(entry.path()) {
                if auditable {
                    spdx_headers.insert(rel_str.clone(), extract_spdx_raw_from_content(&content));
                }
                if want_content {
                    file_contents.insert(rel_str.clone(), content);
                }
            } else if auditable {
                // Unreadable/binary auditable file: header absent.
                spdx_headers.insert(rel_str.clone(), None);
            }
        }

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
