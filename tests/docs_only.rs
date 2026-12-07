// SPDX-License-Identifier: MPL-2.0
// Copyright (c) Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// The docs-only invariant, end to end through the CLI. Every case has a
// control that differs in one input and flips the outcome, so a test that
// passes because nothing ran cannot pass here.
//
// Deed facts are read from tests/fixtures/deed/*/provisioning_praxis.ast.json
// (see tests/fixtures/deed/README.adoc for their provenance).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const RULE: &str = "docs-only-no-code";

fn plasma() -> Command {
    Command::new(env!("CARGO_BIN_EXE_plasma"))
}

fn manifest() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn policy() -> String {
    manifest()
        .join("plasma-engine/policies/docs-only.plasma.toml")
        .display()
        .to_string()
}

fn ast(case: &str) -> String {
    manifest()
        .join("tests/fixtures/deed")
        .join(case)
        .join("provisioning_praxis.ast.json")
        .display()
        .to_string()
}

fn tree(files: &[&str]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for f in files {
        let p = dir.path().join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "x\n").unwrap();
    }
    dir
}

fn check(dir: &Path, extra: &[&str]) -> Output {
    let mut cmd = plasma();
    cmd.args([
        "check",
        dir.to_str().unwrap(),
        "--policy",
        &policy(),
        "--format",
        "json",
    ]);
    cmd.args(extra);
    cmd.output().expect("plasma check must run")
}

/// (exit code, violating subjects of the docs-only rule, sorted).
fn run(dir: &Path, deed_case: &str) -> (i32, Vec<String>) {
    let out = check(dir, &["--deed-ast", &ast(deed_case)]);
    let code = out.status.code().unwrap();
    assert!(
        code == 0 || code == 1,
        "unexpected exit {code}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let eval: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut subjects: Vec<String> = eval["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == RULE && f["status"] == "violation")
        .map(|f| f["subject"].as_str().unwrap().to_string())
        .collect();
    subjects.sort();
    (code, subjects)
}

const DOCS_TREE: &[&str] = &[
    "README.adoc",
    "LICENSE",
    "docs/guide.adoc",
    "docs/img/a.svg",
];

#[test]
fn docs_only_tree_has_no_finding() {
    let dir = tree(DOCS_TREE);
    assert_eq!(run(dir.path(), "docs"), (0, vec![]));
    // Control: one code file flips it.
    let dir = tree(&[DOCS_TREE, &["docs/x.rs"]].concat());
    assert_eq!(run(dir.path(), "docs"), (1, vec!["docs/x.rs".into()]));
}

#[test]
fn cargo_toml_at_depth_four_is_named() {
    let dir = tree(&[DOCS_TREE, &["docs/a/b/c/Cargo.toml"]].concat());
    assert_eq!(
        run(dir.path(), "docs"),
        (1, vec!["docs/a/b/c/Cargo.toml".into()])
    );

    // The SARIF rule id is the stable, namespaced one.
    let out = check(dir.path(), &["--deed-ast", &ast("docs")]);
    assert_eq!(out.status.code(), Some(1));
    let mut cmd = plasma();
    let sarif = cmd
        .args(["check", dir.path().to_str().unwrap(), "--policy", &policy()])
        .args(["--format", "sarif", "--deed-ast", &ast("docs")])
        .output()
        .unwrap();
    assert_eq!(sarif.status.code(), Some(1));
    let s: serde_json::Value = serde_json::from_slice(&sarif.stdout).unwrap();
    let result = &s["runs"][0]["results"][0];
    assert_eq!(result["ruleId"], "plasma/docs-only-no-code");
    assert_eq!(result["level"], "error");
}

#[test]
fn code_inside_declared_workspace_is_allowed() {
    let inside = [
        "tools/site-gen/Cargo.toml",
        "tools/site-gen/src/main.rs",
        "examples/demo/package.json",
        "examples/demo/deep/x/y.mjs",
    ];
    let dir = tree(&[DOCS_TREE, &inside].concat());
    assert_eq!(run(dir.path(), "docs-workspaces"), (0, vec![]));
    // Control: the same tree against a deed with no workspaces.
    assert_eq!(run(dir.path(), "docs").1.len(), inside.len());
}

#[test]
fn code_outside_declared_workspace_is_reported() {
    // tools/site-genx shares a string prefix with tools/site-gen but is not
    // under it: membership is per path component.
    let dir = tree(
        &[
            DOCS_TREE,
            &[
                "tools/site-gen/src/ok.rs",
                "tools/site-genx/a.rs",
                "src/lib.rs",
                "tools/x.gleam",
            ],
        ]
        .concat(),
    );
    assert_eq!(
        run(dir.path(), "docs-workspaces"),
        (
            1,
            vec![
                "src/lib.rs".into(),
                "tools/site-genx/a.rs".into(),
                "tools/x.gleam".into()
            ]
        )
    );
}

#[test]
fn non_docs_archetype_rule_does_not_apply() {
    let dir = tree(&[DOCS_TREE, &["src/lib.rs", "Cargo.toml"]].concat());
    assert_eq!(run(dir.path(), "library"), (0, vec![]));
    // Control: same tree, docs deed.
    assert_eq!(run(dir.path(), "docs").0, 1);
}

#[test]
fn archetype_only_in_a_comment_is_not_declared() {
    // The deed's only `:archetype "docs"` text sits in comments; the
    // canonical parser treats comments as separators, so the AST has no
    // archetype at all.
    let deed = std::fs::read_to_string(
        manifest().join("tests/fixtures/deed/comment/provisioning_praxis.deed"),
    )
    .unwrap();
    assert!(
        deed.contains(":archetype \"docs\""),
        "fixture must carry the comment hole"
    );
    let dir = tree(&[DOCS_TREE, &["src/lib.rs"]].concat());
    assert_eq!(run(dir.path(), "comment"), (0, vec![]));
    // Control: same tree, docs deed.
    assert_eq!(run(dir.path(), "docs"), (1, vec!["src/lib.rs".into()]));
}

#[test]
fn malformed_ast_is_an_error_exit() {
    let dir = tree(&[DOCS_TREE, &["src/lib.rs"]].concat());
    for bad in ["not-tagged", "truncated"] {
        let f = manifest()
            .join("tests/fixtures/deed/malformed")
            .join(format!("{bad}.ast.json"));
        let out = check(dir.path(), &["--deed-ast", f.to_str().unwrap()]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{bad}: malformed AST must exit 2"
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("deed AST"));

        let facts = plasma()
            .args([
                "facts",
                dir.path().to_str().unwrap(),
                "--deed-ast",
                f.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(facts.status.code(), Some(2), "{bad}: facts must refuse too");
        assert!(facts.stdout.is_empty(), "no partial snapshot on error");
    }
    // A missing file is an error, not an absent deed.
    let out = check(dir.path(), &["--deed-ast", "/nonexistent/deed.json"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn deed_policy_without_deed_input_is_refused() {
    let dir = tree(&[DOCS_TREE, &["src/lib.rs"]].concat());
    let out = check(dir.path(), &[]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "no silent pass without deed facts"
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("--deed-ast"));
    // Control: an explicit assertion that there is no deed is accepted, and
    // the rule then does not apply.
    let out = check(dir.path(), &["--no-deed"]);
    assert_eq!(out.status.code(), Some(0));
    // The two flags are exclusive.
    let out = check(dir.path(), &["--no-deed", "--deed-ast", &ast("docs")]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn third_party_is_excluded_at_any_depth() {
    let dir = tree(
        &[
            DOCS_TREE,
            &[
                "third_party/x/lib.rs",
                "docs/third_party/y.js",
                "third_partyx/z.rs",
            ],
        ]
        .concat(),
    );
    // third_partyx is not third_party: control inside the same tree.
    assert_eq!(
        run(dir.path(), "docs"),
        (1, vec!["third_partyx/z.rs".into()])
    );
}

#[test]
fn walk_skip_set_is_pinned() {
    // Plasma's walk never sees these. .git, node_modules, target and vendor
    // match the shell check; .github (any dot-dir), _build and deps are
    // skipped by plasma but read by the shell check — a stated departure.
    let skipped = [
        ".git/hooks/x.js",
        ".github/scripts/x.js",
        "node_modules/p/index.js",
        "target/debug/x.rs",
        "vendor/c/lib.rs",
        "_build/x.ex",
        "deps/d/mix.exs",
        "docs/node_modules/q.js",
    ];
    let dir = tree(&[DOCS_TREE, &skipped].concat());
    assert_eq!(run(dir.path(), "docs"), (0, vec![]));
    // Control: the same names one level off the skip set are seen.
    let dir = tree(&[DOCS_TREE, &["github/scripts/x.js", "build/x.ex"]].concat());
    assert_eq!(run(dir.path(), "docs").1.len(), 2);
}

#[test]
fn default_snapshot_is_byte_identical_without_deed_ast() {
    // The golden was produced by `plasma facts .` built from main at
    // 5438303 (before deed facts existed) on exactly this tree.
    let dir = tempfile::tempdir().unwrap();
    let write = |rel: &str, content: &str| {
        let p = dir.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    };
    write("README.adoc", "= Example\n");
    write("LICENSE", "license text\n");
    write(
        "docs/a/b/c/Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\n",
    );
    write(
        "src/lib.rs",
        "// SPDX-License-Identifier: MPL-2.0\nfn f() {}\n",
    );

    let golden =
        std::fs::read(manifest().join("tests/fixtures/facts-default-golden.json")).unwrap();
    let out = plasma()
        .current_dir(dir.path())
        .args(["facts", "."])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, golden, "default snapshot must not change");

    // Control: with --deed-ast the snapshot gains the additive field.
    let out = plasma()
        .current_dir(dir.path())
        .args(["facts", ".", "--deed-ast", &ast("docs-workspaces")])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_ne!(out.stdout, golden);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["deed"]["archetype"], "docs");
    assert_eq!(v["deed"]["workspaces"][0]["path"], "examples/demo");
    assert_eq!(v["deed"]["workspaces"][1]["path"], "tools/site-gen");
}

#[test]
fn docs_only_json_is_deterministic() {
    let dir = tree(&[DOCS_TREE, &["src/a.rs", "b/package.json", "c/d.hs"]].concat());
    let a = check(dir.path(), &["--deed-ast", &ast("docs")]).stdout;
    let b = check(dir.path(), &["--deed-ast", &ast("docs")]).stdout;
    assert_eq!(a, b);
}

/// Regenerates every fixture AST with the canonical parser and compares
/// bytes. Needs bun and a checkout of metadatastician/standards:
///
///   PLASMA_DEED_LINT=/path/to/standards/1-formats/deed/tools/deed_lint.js \
///     cargo test --test docs_only -- --ignored
#[test]
#[ignore = "needs bun and PLASMA_DEED_LINT (path to the canonical deed_lint.js)"]
fn fixtures_match_canonical_deed_lint() {
    let lint = std::env::var("PLASMA_DEED_LINT").expect("set PLASMA_DEED_LINT");
    for case in ["docs", "docs-workspaces", "comment", "library"] {
        let dir = manifest().join("tests/fixtures/deed").join(case);
        let out = Command::new("bun")
            .arg(&lint)
            .arg("--ast-json")
            .arg(dir.join("provisioning_praxis.deed"))
            .output()
            .expect("bun must run");
        assert!(
            out.status.success(),
            "{case}: deed_lint refused the fixture deed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let expected = std::fs::read(dir.join("provisioning_praxis.ast.json")).unwrap();
        assert_eq!(
            out.stdout, expected,
            "{case}: fixture AST differs from deed_lint output"
        );
    }
}
