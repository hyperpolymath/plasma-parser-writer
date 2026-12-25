// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// End-to-end tests of previously unexercised CLI entrypoints. Every write
// operates only inside a disposable temporary directory; never on a real
// checkout. These tests assert observable behaviour and refusal semantics.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn plasma(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_plasma"))
        .args(args)
        .output()
        .expect("plasma binary must launch")
}

fn file(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, text).unwrap();
}

#[test]
fn migration_detects_mit_and_preserves_original_license_backup() {
    // Force a dot-prefixed repository root; filtering its own name used
    // to prevent the migration walk from visiting any source files.
    let root = tempfile::Builder::new()
        .prefix(".plasma-hidden-root-")
        .tempdir()
        .unwrap();
    let original = "MIT License\nPermission is hereby granted, free of charge\n";
    file(&root.path().join("LICENSE"), original);
    file(
        &root.path().join("src/lib.rs"),
        "// SPDX-License-Identifier: MIT\npub fn example() {}\n",
    );
    file(
        &root.path().join("Cargo.toml"),
        "[package]\nname = \"example\"\nversion = \"0.1.0\"\nlicense = \"MIT\"\n",
    );
    file(
        &root.path().join("package.json"),
        "{ \"name\": \"example\", \"license\": \"MIT\" }\n",
    );
    let output = plasma(&[
        "migrate",
        "--path",
        root.path().to_str().unwrap(),
        "--to",
        "MPL-2.0",
    ]);
    assert!(
        output.status.success(),
        "migration: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(root.path().join("LICENSE.MIT.bak")).unwrap(),
        original,
        "the original licence must be recoverable without mutation"
    );
    assert!(fs::read_to_string(root.path().join("LICENSE"))
        .unwrap()
        .contains("Mozilla Public License"));
    assert!(fs::read_to_string(root.path().join("src/lib.rs"))
        .unwrap()
        .starts_with("// SPDX-License-Identifier: MPL-2.0"));
    assert!(fs::read_to_string(root.path().join("Cargo.toml"))
        .unwrap()
        .contains("license = \"MPL-2.0\""));
    assert!(fs::read_to_string(root.path().join("package.json"))
        .unwrap()
        .contains("\"license\": \"MPL-2.0\""));
}

#[test]
fn migration_without_licence_refuses_before_mutating_files() {
    let root = tempfile::tempdir().unwrap();
    file(&root.path().join("src/lib.rs"), "fn unchanged() {}\n");
    let output = plasma(&["migrate", "--path", root.path().to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("No LICENSE file"));
    assert!(!root.path().join("LICENSE").exists());
    assert_eq!(
        fs::read_to_string(root.path().join("src/lib.rs")).unwrap(),
        "fn unchanged() {}\n"
    );
}

#[test]
fn migration_with_identical_current_and_target_license_is_noop() {
    let root = tempfile::tempdir().unwrap();
    let original = "MIT License\nPermission is hereby granted, free of charge\n";
    file(&root.path().join("LICENSE"), original);
    let output = plasma(&[
        "migrate",
        "--path",
        root.path().to_str().unwrap(),
        "--from",
        "MIT",
        "--to",
        "MIT",
    ]);
    assert!(output.status.success());
    assert_eq!(
        fs::read_to_string(root.path().join("LICENSE")).unwrap(),
        original
    );
    assert!(!root.path().join("LICENSE.MIT.bak").exists());
}

#[test]
fn audit_reports_missing_headers_without_writing_until_fix_is_requested() {
    let root = tempfile::tempdir().unwrap();
    file(&root.path().join("src/lib.rs"), "pub fn no_header() {}\n");
    let path = root.path().to_str().unwrap();
    let dry = plasma(&["audit", path, "--license", "MPL-2.0"]);
    assert_eq!(dry.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&dry.stdout).contains("MISSING"),
        "audit: {}",
        String::from_utf8_lossy(&dry.stdout)
    );
    assert_eq!(
        fs::read_to_string(root.path().join("src/lib.rs")).unwrap(),
        "pub fn no_header() {}\n"
    );
    let fixed = plasma(&["audit", path, "--license", "MPL-2.0", "--fix"]);
    assert!(
        fixed.status.success(),
        "audit --fix: {}",
        String::from_utf8_lossy(&fixed.stderr)
    );
    let repaired = fs::read_to_string(root.path().join("src/lib.rs")).unwrap();
    assert!(
        repaired.contains("SPDX-License-Identifier: MPL-2.0"),
        "audit stdout: {}; source after --fix: {repaired}",
        String::from_utf8_lossy(&fixed.stdout)
    );
    assert!(String::from_utf8_lossy(&fixed.stdout).contains("FIXED"));
}

#[test]
fn audit_rejects_invalid_spdx_without_writing() {
    let root = tempfile::tempdir().unwrap();
    file(&root.path().join("lib.rs"), "fn kept() {}\n");
    let output = plasma(&[
        "audit",
        root.path().to_str().unwrap(),
        "--license",
        "MIT@",
        "--fix",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid --license"));
    assert_eq!(
        fs::read_to_string(root.path().join("lib.rs")).unwrap(),
        "fn kept() {}\n"
    );
}

#[test]
fn init_adds_a_real_license_and_is_idempotent_without_rewriting_other_manifests() {
    let root = tempfile::tempdir().unwrap();
    file(
        &root.path().join("Cargo.toml"),
        "[package]\nname = \"example\"\nversion = \"0.1.0\"\nlicense = \"\"\n",
    );
    file(
        &root.path().join("package.json"),
        "{ \"license\": \"MIT\" }\n",
    );
    file(
        &root.path().join("mix.exs"),
        "defmodule Example.MixProject do end\n",
    );
    let args = [
        "init",
        "--path",
        root.path().to_str().unwrap(),
        "--license",
        "MPL-2.0",
        "--author",
        "Example Maintainer",
    ];
    for iteration in 0..2 {
        let result = plasma(&args);
        assert!(
            result.status.success(),
            "init iteration {iteration}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let license = fs::read_to_string(root.path().join("LICENSE")).unwrap();
    assert!(license.contains("Mozilla Public License"));
    let cargo = fs::read_to_string(root.path().join("Cargo.toml")).unwrap();
    assert_eq!(cargo.matches("SPDX-License-Identifier").count(), 1);
    assert!(cargo.contains("license = \"MPL-2.0\""));
    assert!(cargo.contains("Example Maintainer"));
    assert_eq!(
        fs::read_to_string(root.path().join("package.json")).unwrap(),
        "{ \"license\": \"MIT\" }\n"
    );
    assert_eq!(
        fs::read_to_string(root.path().join("mix.exs")).unwrap(),
        "defmodule Example.MixProject do end\n"
    );
}

#[test]
fn init_missing_directory_refuses_without_creating_it() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("not-a-directory");
    let output = plasma(&["init", "--path", missing.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!missing.exists());
}

#[test]
fn badge_emits_four_document_formats_and_honours_style() {
    let output = plasma(&["badge", "--license", "MPL-2.0", "--style", "flat-square"]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Markdown:"));
    assert!(stdout.contains("AsciiDoc:"));
    assert!(stdout.contains("HTML:"));
    assert!(stdout.contains("reStructuredText:"));
    assert!(stdout.contains("License-MPL--2.0-blue.svg?style=flat-square"));
    assert!(stdout.contains("https://spdx.org/licenses/MPL-2.0.html"));
}

#[test]
fn human_check_report_has_a_readable_compliance_summary() {
    let output = plasma(&["check", env!("CARGO_MANIFEST_DIR")]);
    assert!(
        output.status.success(),
        "check: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("repo-hygiene"), "human report: {stdout}");
    assert!(!stdout.is_empty());
}

/// Every file under `root` with its bytes.
fn tree(root: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    fn walk(dir: &Path, root: &Path, out: &mut std::collections::BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, root, out);
            } else {
                let name = path.strip_prefix(root).unwrap().display().to_string();
                out.insert(name, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = Default::default();
    walk(root, root, &mut out);
    out
}

/// A tree with one file in every state the audit reports.
fn audit_fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let at = |name: &str, text: &str| file(&root.path().join(name), text);
    at("LICENSE", "text\n");
    at("ok.rs", "// SPDX-License-Identifier: MPL-2.0\n");
    at("missing.rs", "fn main() {}\n");
    at("run.sh", "#!/bin/sh\necho hi\n");
    at("wrong.rs", "// SPDX-License-Identifier: MIT\n");
    at("broken.rs", "// SPDX-License-Identifier: MIT@\n");
    at(
        "low.sh",
        &format!("{}# SPDX-License-Identifier: MIT\n", "#\n".repeat(20)),
    );
    root
}

#[test]
fn audit_without_fix_writes_nothing_at_all() {
    let root = audit_fixture();
    let before = tree(root.path());
    let path = root.path().to_str().unwrap();
    for args in [
        vec!["audit", path],
        vec!["audit", path, "--license", "MIT"],
        vec!["audit", path, "--license", "GPL-3.0-or-later"],
    ] {
        assert_eq!(plasma(&args).status.code(), Some(1), "{args:?}");
        assert_eq!(tree(root.path()), before, "{args:?} changed the tree");
    }
}

#[test]
fn audit_fix_adds_missing_headers_and_never_changes_a_stated_licence() {
    let root = audit_fixture();
    let before = tree(root.path());
    let path = root.path().to_str().unwrap();
    let first = plasma(&["audit", path, "--fix"]);
    let after = tree(root.path());

    // Files that state a licence, right or wrong, are byte-identical, and
    // because some still need a person the audit still fails.
    assert_eq!(first.status.code(), Some(1));
    for name in ["LICENSE", "ok.rs", "wrong.rs", "broken.rs", "low.sh"] {
        assert_eq!(after[name], before[name], "{name}");
    }
    assert!(String::from_utf8_lossy(&after["missing.rs"])
        .starts_with("// SPDX-License-Identifier: MPL-2.0\n"));
    assert!(String::from_utf8_lossy(&after["run.sh"])
        .starts_with("#!/bin/sh\n# SPDX-License-Identifier: MPL-2.0\n"));

    // Fixing twice changes nothing more.
    plasma(&["audit", path, "--fix"]);
    assert_eq!(tree(root.path()), after);
}

#[test]
fn audit_refuses_a_broken_zone_file_instead_of_guessing() {
    let root = audit_fixture();
    file(
        &root.path().join(".plasma.toml"),
        "[project]\ndefault-license = \"MIT@\"\n",
    );
    let before = tree(root.path());
    let output = plasma(&["audit", root.path().to_str().unwrap(), "--fix"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains(".plasma.toml"));
    assert_eq!(tree(root.path()), before);
}

#[test]
fn audit_fix_writes_a_compound_licence_with_its_parentheses() {
    let root = tempfile::tempdir().unwrap();
    file(&root.path().join("lib.rs"), "fn f() {}\n");
    let expr = "(MIT OR Apache-2.0) AND BSD-3-Clause";
    let path = root.path().to_str().unwrap();
    assert!(plasma(&["audit", path, "--license", expr, "--fix"])
        .status
        .success());
    let text = fs::read_to_string(root.path().join("lib.rs")).unwrap();
    assert!(text.starts_with(&format!("// SPDX-License-Identifier: {expr}\n")));
}

#[test]
fn audit_tells_or_later_from_only() {
    let root = tempfile::tempdir().unwrap();
    file(
        &root.path().join("lib.rs"),
        "// SPDX-License-Identifier: GPL-3.0-or-later\n",
    );
    let path = root.path().to_str().unwrap();
    let run = |licence| plasma(&["audit", path, "--license", licence]).status.code();
    assert_eq!(run("GPL-3.0-or-later"), Some(0));
    assert_eq!(run("GPL-3.0-only"), Some(1));
}

/// The same policy and repository give identical bytes, whatever order the
/// files were created in.
#[test]
fn check_output_is_byte_identical_across_runs_and_creation_orders() {
    let outer = tempfile::tempdir().unwrap();
    let names = ["README.adoc", "a.rs", "b/c.toml", "z.sh", "LICENSE"];
    let run = |order: &[&str]| {
        let root = outer.path().join("repo");
        for name in order {
            file(&root.join(name), "x\n");
        }
        let args = ["check", root.to_str().unwrap(), "--format"];
        let out: Vec<Vec<u8>> = ["json", "sarif", "human", "json"]
            .iter()
            .map(|f| plasma(&[&args[..], &[f]].concat()).stdout)
            .collect();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(out[0], out[3]);
        assert!(!out[0].is_empty());
        out
    };
    let reversed: Vec<&str> = names.iter().rev().copied().collect();
    assert_eq!(run(&names), run(&reversed));
}
