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
fn deep_walk_skips_exactly_the_shell_set() {
    // The deep walk skips only .git, node_modules, target, vendor and
    // third_party, at any depth: the estate shell check's skip set.
    let skipped = [
        ".git/hooks/x.js",
        "node_modules/p/index.js",
        "target/debug/x.rs",
        "vendor/c/lib.rs",
        "third_party/t/lib.rs",
        "docs/node_modules/q.js",
        "a/b/third_party/u.py",
    ];
    let dir = tree(&[DOCS_TREE, &skipped].concat());
    assert_eq!(run(dir.path(), "docs"), (0, vec![]));
}

#[test]
fn deep_walk_sees_dot_dirs_build_and_deps() {
    // The standard walk skipped these; the docs-only rule requires the deep
    // walk, so each is now found (owner ruling 2026-12-07).
    let seen = [
        ".github/scripts/x.js",
        ".tools/main.rs",
        "_build/main.rs",
        "deps/d/mix.exs",
        "docs/.hidden/y.sh",
    ];
    let dir = tree(&[DOCS_TREE, &seen].concat());
    let mut want: Vec<String> = seen.iter().map(|s| s.to_string()).collect();
    want.sort();
    assert_eq!(run(dir.path(), "docs"), (1, want));
    // Control: a .git directory is still skipped.
    let dir = tree(&[DOCS_TREE, &[".git/x.sh"]].concat());
    assert_eq!(run(dir.path(), "docs"), (0, vec![]));
}

#[test]
fn new_code_types_are_found() {
    // Owner ruling 2026-12-07: *.cjs, *.py and *.sh are code.
    let code = ["scripts/setup.sh", "tools/gen.py", "lib/x.cjs"];
    let dir = tree(&[DOCS_TREE, &code].concat());
    let mut want: Vec<String> = code.iter().map(|s| s.to_string()).collect();
    want.sort();
    assert_eq!(run(dir.path(), "docs"), (1, want));
    // Control: near-misses are not code.
    let dir = tree(&[DOCS_TREE, &["notes.shx", "a.pyc.txt", "x.cjs.md"]].concat());
    assert_eq!(run(dir.path(), "docs"), (0, vec![]));
}

fn facts_snapshot(dir: &Path, walk: &str, deed: Option<&str>) -> tempfile::NamedTempFile {
    let mut cmd = plasma();
    cmd.args(["facts", dir.to_str().unwrap(), "--walk", walk]);
    if let Some(case) = deed {
        cmd.args(["--deed-ast", &ast(case)]);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let f = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(f.path(), &out.stdout).unwrap();
    f
}

fn check_snapshot(snapshot: &Path, extra: &[&str]) -> Output {
    plasma()
        .args([
            "check",
            "--policy",
            &policy(),
            "--format",
            "json",
            "--facts",
        ])
        .arg(snapshot)
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn narrower_snapshot_is_a_typed_error() {
    let dir = tree(&[DOCS_TREE, &[".tools/main.rs"]].concat());
    // A standard-walk snapshot cannot show the deep coverage the rule needs.
    let standard = facts_snapshot(dir.path(), "standard", Some("docs"));
    let out = check_snapshot(standard.path(), &[]);
    assert_eq!(out.status.code(), Some(2), "narrower snapshot must exit 2");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("requires the deep walk"), "{err}");
    assert!(out.stdout.is_empty(), "no findings from a refused snapshot");

    // Control: a deep snapshot of the same tree is accepted and finds it.
    let deep = facts_snapshot(dir.path(), "deep", Some("docs"));
    let out = check_snapshot(deep.path(), &[]);
    assert_eq!(out.status.code(), Some(1));
    let eval: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(eval["findings"][0]["subject"], ".tools/main.rs");
}

#[test]
fn forged_coverage_claim_is_a_typed_error() {
    let dir = tree(DOCS_TREE);
    let deep = facts_snapshot(dir.path(), "deep", Some("docs"));
    let mut v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(deep.path()).unwrap()).unwrap();
    // Claim deep, but record a wider skip set.
    v["coverage"]["skipped"]
        .as_array_mut()
        .unwrap()
        .push("scripts".into());
    std::fs::write(deep.path(), serde_json::to_vec(&v).unwrap()).unwrap();
    let out = check_snapshot(deep.path(), &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("inconsistent"));
}

#[test]
fn snapshot_deed_sources_are_unambiguous() {
    let dir = tree(&[DOCS_TREE, &["src/lib.rs"]].concat());
    // Snapshot without deed facts: the deed must still be supplied.
    let bare = facts_snapshot(dir.path(), "deep", None);
    assert_eq!(check_snapshot(bare.path(), &[]).status.code(), Some(2));
    // Control: supplying it alongside the snapshot works.
    let out = check_snapshot(bare.path(), &["--deed-ast", &ast("docs")]);
    assert_eq!(out.status.code(), Some(1));
    // Snapshot with deed facts plus --deed-ast: two sources, refused.
    let with = facts_snapshot(dir.path(), "deep", Some("docs"));
    let out = check_snapshot(with.path(), &["--deed-ast", &ast("library")]);
    assert_eq!(out.status.code(), Some(2));
    // --facts with an explicit path is a usage error.
    let out = plasma()
        .args(["check", dir.path().to_str().unwrap(), "--policy", &policy()])
        .arg("--facts")
        .arg(with.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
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

    // An explicit standard walk is the default: byte-identical, no coverage.
    let out = plasma()
        .current_dir(dir.path())
        .args(["facts", ".", "--walk", "standard"])
        .output()
        .unwrap();
    assert_eq!(out.stdout, golden);

    // `plasma check` with a policy that requires no walk does not change
    // what is collected: repo-hygiene's verdict on this tree is as before.
    let out = plasma()
        .current_dir(dir.path())
        .args(["check", ".", "--format", "json"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["policy_id"], "repo-hygiene");

    // Control: the deep walk records its coverage additively.
    let out = plasma()
        .current_dir(dir.path())
        .args(["facts", ".", "--walk", "deep"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["coverage"]["walk"], "deep");
    assert_eq!(
        v["coverage"]["skipped"],
        serde_json::json!([".git", "node_modules", "target", "third_party", "vendor"])
    );
}

#[test]
fn declared_tooling_is_not_product() {
    // docs-tooling declares shell scripts/**/*.sh and build/just/*.sh, and
    // js tools/*.mjs.
    let tooling = [
        "scripts/setup.sh",
        "scripts/ci/deep/check.sh",
        "build/just/provision-lib.sh",
        "tools/gen.mjs",
    ];
    let dir = tree(&[DOCS_TREE, &tooling].concat());
    assert_eq!(run(dir.path(), "docs-tooling"), (0, vec![]));
    // Control: the same tree against a deed without tooling reports all four.
    assert_eq!(run(dir.path(), "docs").1.len(), tooling.len());
}

#[test]
fn script_outside_declared_tooling_is_reported() {
    // A NEW script outside every tooling set, and code of another type
    // inside a tooling directory, are both still caught.
    let dir = tree(
        &[
            DOCS_TREE,
            &[
                "scripts/setup.sh",
                "deploy.sh",
                "build/just/sub/x.sh",
                "tools/gen.js",
                "scripts/helper.py",
            ],
        ]
        .concat(),
    );
    assert_eq!(
        run(dir.path(), "docs-tooling"),
        (
            1,
            vec![
                "build/just/sub/x.sh".into(),
                "deploy.sh".into(),
                "scripts/helper.py".into(),
                "tools/gen.js".into(),
            ]
        )
    );
}

#[test]
fn commented_out_tooling_is_ignored() {
    let deed = std::fs::read_to_string(
        manifest().join("tests/fixtures/deed/tooling-commented/provisioning_praxis.deed"),
    )
    .unwrap();
    assert!(
        deed.contains("; (tooling"),
        "fixture must carry the commented clause"
    );
    let dir = tree(&[DOCS_TREE, &["scripts/setup.sh"]].concat());
    assert_eq!(
        run(dir.path(), "tooling-commented"),
        (1, vec!["scripts/setup.sh".into()])
    );
    // Control: the live clause excludes the same file.
    assert_eq!(run(dir.path(), "docs-tooling"), (0, vec![]));
}

#[test]
fn tooling_globs_do_not_reach_dotfiles() {
    // tooling-dotfiles declares shell tools/*.sh, deep/**/*.sh, dot/.*.sh.
    // As in bash without dotglob, `*` and `**` never match a leading dot,
    // so a hidden script is product code unless a pattern spells the dot.
    let dir = tree(
        &[
            DOCS_TREE,
            &[
                "tools/ok.sh",
                "tools/.hidden.sh",
                "tools/.sh",
                "deep/d/x.sh",
                "deep/.d/x.sh",
                "dot/.spelled.sh",
            ],
        ]
        .concat(),
    );
    assert_eq!(
        run(dir.path(), "tooling-dotfiles"),
        (
            1,
            vec![
                "deep/.d/x.sh".into(),
                "tools/.hidden.sh".into(),
                "tools/.sh".into(),
            ]
        )
    );
    // Control: without the hidden files, the same deed reports nothing.
    let dir = tree(
        &[
            DOCS_TREE,
            &["tools/ok.sh", "deep/d/x.sh", "dot/.spelled.sh"],
        ]
        .concat(),
    );
    assert_eq!(run(dir.path(), "tooling-dotfiles"), (0, vec![]));
}

#[test]
fn unknown_tooling_check_is_an_error() {
    let dir = tree(&[DOCS_TREE, &["scripts/x.py"]].concat());
    let out = check(dir.path(), &["--deed-ast", &ast("tooling-unknown-check")]);
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("python"), "{err}");
    assert!(out.stdout.is_empty());
    // facts refuses the same AST.
    let out = plasma()
        .args(["facts", dir.path().to_str().unwrap()])
        .args(["--deed-ast", &ast("tooling-unknown-check")])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn unknown_walk_is_a_usage_error() {
    let dir = tree(DOCS_TREE);
    let out = plasma()
        .args(["facts", dir.path().to_str().unwrap(), "--walk", "shallow"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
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
    for case in [
        "docs",
        "docs-workspaces",
        "comment",
        "library",
        "docs-tooling",
        "tooling-commented",
        "tooling-unknown-check",
        "tooling-dotfiles",
    ] {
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
