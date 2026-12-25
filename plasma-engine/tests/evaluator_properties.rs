// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// Property tests for the evaluator's guarantees in
// docs/engine-v0-design.adoc: determinism, totality, and what happens when
// an obligation and a prohibition disagree. Policies and fact sets come from
// a seeded generator, so a failure names the seed that reproduces it and
// the suite needs no new dependency.

use plasma_engine::ast::OverlayEffect;
use plasma_engine::{
    evaluate, load_policy_str, plan, ActionKind, Condition, FactSet, FindingStatus, FixContext,
    Modality, Overlay, Policy, PolicyFormat, PolicyVersion, Resource, Rule, Severity, Subject,
};
use plasma_parser::spdx::parse_spdx_expr;
use std::collections::{BTreeMap, BTreeSet};

const CASES: u64 = 1000;

/// SplitMix64: small, seeded, and the same on every platform.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick(&mut self, from: &[&str]) -> String {
        from[self.below(from.len())].to_string()
    }
}

// Small vocabularies, so rules and facts meet often. The odd entries are
// there on purpose: empty, non-ASCII, `..`, overflowing numbers.
const PATHS: &[&str] = &[
    "LICENSE",
    "README.adoc",
    "src/a.rs",
    "src/b.rs",
    "main.rs",
    ".hidden",
    "a/../b",
    "é/ß.rs",
    "a b.toml",
    "",
];
const GLOBS: &[&str] = &[
    "**/*.rs", "LICENSE*", "src/*", "*", "**", "a?b*", "[!a]*", "", "é/*",
];
const HEADERS: &[&str] = &[
    "MPL-2.0",
    "MIT OR Apache-2.0",
    "MIT@",
    "",
    "((",
    "GPL-3.0-or-later",
    "GPL-3.0-only",
];
const VERSIONS: &[&str] = &[
    "0.1",
    "1.2.3",
    "99999999999999999999999.1",
    "beta",
    "",
    "1..2",
    "é",
];

fn condition(g: &mut Gen, depth: usize) -> Condition {
    match g.below(if depth == 0 { 10 } else { 13 }) {
        0 | 1 => Condition::True,
        2 => Condition::RepoHasFile {
            path: g.pick(GLOBS),
        },
        3 => Condition::HasSpdxHeader,
        4 => Condition::SpdxLicenseIs {
            expr: g.pick(HEADERS),
        },
        5 => Condition::GovernanceFlagSet {
            key: "version".into(),
            value: g.pick(VERSIONS),
        },
        6 => Condition::VersionAtLeast {
            version: g.pick(VERSIONS),
        },
        7 => Condition::FileMatchesPattern {
            path: g.pick(PATHS),
            pattern: g.pick(&["^x", "", "(a|b)+", "é"]),
        },
        8 => Condition::SubjectPathMatches {
            patterns: vec![g.pick(GLOBS)],
        },
        9 => match g.below(3) {
            0 => Condition::InDeclaredWorkspace,
            1 => Condition::InDeclaredTooling,
            _ => Condition::DeedArchetypeIs {
                archetype: "x".into(),
            },
        },
        10 => Condition::Not {
            of: Box::new(condition(g, depth - 1)),
        },
        11 => Condition::All {
            of: (0..g.below(3)).map(|_| condition(g, depth - 1)).collect(),
        },
        _ => Condition::Any {
            of: (0..g.below(3)).map(|_| condition(g, depth - 1)).collect(),
        },
    }
}

fn rule(g: &mut Gen, id: String) -> Rule {
    Rule {
        id,
        modality: [
            Modality::Obligation,
            Modality::Prohibition,
            Modality::Permission,
        ][g.below(3)],
        severity: [Severity::Error, Severity::Warning, Severity::Info][g.below(3)],
        subject: match g.below(4) {
            0 => Subject::Repo,
            1 => Subject::File {
                path: g.pick(PATHS),
            },
            2 => Subject::FilePattern {
                patterns: vec![g.pick(GLOBS), g.pick(GLOBS)],
            },
            _ => Subject::Metadata {
                key: "version".into(),
            },
        },
        resource: match g.below(5) {
            0 => Resource::File {
                path: g.pick(GLOBS),
            },
            1 => Resource::Header,
            2 => Resource::Manifest {
                path: g.pick(GLOBS),
            },
            3 => Resource::GovernanceField {
                key: "version".into(),
            },
            _ => Resource::SubjectFile,
        },
        condition: condition(g, 3),
        action: [ActionKind::Present, ActionKind::Absent, ActionKind::Valid][g.below(3)].clone(),
        rationale: None,
        source: None,
        requires_walk: None,
    }
}

fn policy_of(rules: Vec<Rule>) -> Policy {
    Policy {
        schema_version: PolicyVersion { major: 0, minor: 3 },
        id: "generated".into(),
        version: PolicyVersion { major: 1, minor: 0 },
        rules,
        overlays: Vec::new(),
    }
}

/// A policy the loader accepts, sometimes with an overlay that replaces the
/// first base rule and adds another.
fn policy(g: &mut Gen) -> Policy {
    let count = 1 + g.below(4);
    let mut p = policy_of((0..count).map(|i| rule(g, format!("r{i}"))).collect());
    if g.below(2) == 0 {
        p.overlays.push(Overlay {
            id: "o".into(),
            applies_to: Vec::new(),
            effects: vec![
                OverlayEffect::OverrideRules {
                    ids: vec!["r0".into()],
                },
                OverlayEffect::AddRules {
                    rules: vec![rule(g, "r0".into()), rule(g, "added".into())],
                },
            ],
        });
    }
    p
}

fn facts(g: &mut Gen) -> FactSet {
    let mut files = BTreeSet::new();
    let mut spdx_headers = BTreeMap::new();
    let mut file_contents = BTreeMap::new();
    for path in PATHS {
        if g.below(2) == 0 {
            files.insert(path.to_string());
            let header = (g.below(3) > 0).then(|| g.pick(HEADERS));
            spdx_headers.insert(path.to_string(), header);
            file_contents.insert(path.to_string(), g.pick(&["x", "", "aab", "é"]));
        }
    }
    let mut metadata = BTreeMap::new();
    if g.below(3) > 0 {
        metadata.insert("version".to_string(), g.pick(VERSIONS));
    }
    FactSet {
        root: "root".into(),
        files,
        spdx_headers,
        metadata,
        git: Default::default(),
        file_contents,
        deed: None,
        coverage: None,
    }
}

/// Totality: every loadable policy evaluates on every fact set, is not
/// turned away by admission, gives at most one finding per rule and subject,
/// and its summary counts exactly its findings.
#[test]
fn evaluation_is_total() {
    let mut passes = 0;
    let mut violations = 0;
    for seed in 0..CASES {
        let g = &mut Gen(seed);
        let (p, f) = (policy(g), facts(g));
        let e = evaluate(&p, &f);
        let mut seen = BTreeSet::new();
        for finding in &e.findings {
            assert_ne!(finding.rule_id, "__policy_admission__", "seed {seed}");
            assert!(
                seen.insert((finding.rule_id.clone(), finding.subject.clone())),
                "seed {seed}: two verdicts for {} on {}",
                finding.rule_id,
                finding.subject
            );
        }
        let s = &e.summary;
        let bad = s.errors + s.warnings + s.info;
        assert_eq!((bad + s.passes) as usize, e.findings.len(), "seed {seed}");
        passes += s.passes as usize;
        violations += bad as usize;

        // Every violation is planned or handed over; none is dropped.
        let todo = plan(&p, &e, &FixContext::default());
        assert_eq!(
            todo.actions.len() + todo.manual.len(),
            bad as usize,
            "seed {seed}"
        );
    }
    // Guard against a generator that quietly stops exercising anything.
    assert!(passes > 300 && violations > 300, "{passes} / {violations}");
}

/// Determinism: the same policy and facts give the same bytes, also when
/// the policy has been through TOML or JSON and the facts through JSON.
#[test]
fn evaluation_is_deterministic_to_the_byte() {
    let bytes = |p: &Policy, f: &FactSet| serde_json::to_string(&evaluate(p, f)).unwrap();
    for seed in 0..CASES {
        let g = &mut Gen(seed);
        let (p, f) = (policy(g), facts(g));
        let first = bytes(&p, &f);
        assert_eq!(first, bytes(&p.clone(), &f.clone()), "seed {seed}");

        let json = serde_json::to_string(&p).unwrap();
        let from_json = load_policy_str(&json, PolicyFormat::Json).unwrap();
        assert_eq!(from_json, p, "seed {seed}");
        let toml = toml::to_string(&p).unwrap();
        let from_toml = load_policy_str(&toml, PolicyFormat::Toml).unwrap();
        assert_eq!(from_toml, p, "seed {seed}");

        let snapshot: FactSet = serde_json::from_str(&serde_json::to_string(&f).unwrap()).unwrap();
        assert_eq!(first, bytes(&from_json, &snapshot), "seed {seed}");
        assert_eq!(first, bytes(&from_toml, &snapshot), "seed {seed}");
    }
}

/// Conflict: an obligation and a prohibition of the same thing can never
/// both be satisfied. On every subject the rules apply to, exactly one of
/// them is violated, so no repository passes a contradictory policy, and
/// adding a permission changes neither verdict.
#[test]
fn contradictory_rules_always_fail_and_permission_cannot_mask_them() {
    let mut conflicts = 0;
    for seed in 0..CASES {
        let g = &mut Gen(seed);
        let must = Rule {
            modality: Modality::Obligation,
            severity: Severity::Error,
            ..rule(g, "must".into())
        };
        let mustnt = Rule {
            id: "mustnt".into(),
            modality: Modality::Prohibition,
            ..must.clone()
        };
        let may = Rule {
            id: "may".into(),
            modality: Modality::Permission,
            ..must.clone()
        };
        let f = facts(g);
        let two = evaluate(&policy_of(vec![must.clone(), mustnt.clone()]), &f);
        let three = evaluate(&policy_of(vec![may, must, mustnt]), &f);

        let mut violated: BTreeMap<&str, usize> = BTreeMap::new();
        for finding in &two.findings {
            *violated.entry(&finding.subject).or_default() +=
                usize::from(finding.status == FindingStatus::Violation);
        }
        assert!(
            violated.values().all(|n| *n == 1),
            "seed {seed}: {violated:?}"
        );
        assert_eq!(two.summary.errors as usize, violated.len(), "seed {seed}");
        assert_eq!(three.summary.errors, two.summary.errors, "seed {seed}");
        conflicts += violated.len();
    }
    assert!(conflicts > 300, "{conflicts}");
}

/// Text of a well-formed SPDX expression.
fn expression(g: &mut Gen, depth: usize) -> String {
    match g.below(if depth == 0 { 1 } else { 5 }) {
        0 => g.pick(&[
            "MIT",
            "GPL-3.0-or-later",
            "GPL-2.0+",
            "0BSD",
            "LicenseRef-007",
        ]),
        1 => format!(
            "{} OR {}",
            expression(g, depth - 1),
            expression(g, depth - 1)
        ),
        2 => format!(
            "{} AND {}",
            expression(g, depth - 1),
            expression(g, depth - 1)
        ),
        3 => format!("({})", expression(g, depth - 1)),
        _ => format!("({}) WITH x-1.0", expression(g, depth - 1)),
    }
}

/// Totality of the loader and the SPDX parser on damaged input: an answer
/// or a typed error, never a panic. What parses also prints and re-parses.
#[test]
fn damaged_input_is_refused_not_fatal() {
    let source = include_str!("../policies/docs-only.plasma.toml");
    let chars: Vec<char> = source.chars().collect();
    for seed in 0..400 {
        let g = &mut Gen(seed);
        let mut damaged = chars.clone();
        for _ in 0..=g.below(4) {
            let at = g.below(damaged.len());
            match g.below(3) {
                0 => damaged.truncate(at + 1),
                1 => damaged[at] = ['"', '[', '{', '\0', 'é', '='][g.below(6)],
                _ => {
                    damaged.remove(at);
                    damaged.push('\n');
                }
            }
        }
        let text: String = damaged.into_iter().collect();
        if let Ok(p) = load_policy_str(&text, PolicyFormat::Toml) {
            evaluate(&p, &facts(g));
        }
    }
    let words = [
        "MIT",
        "GPL-3.0-or-later",
        "GPL-2.0+",
        "0BSD",
        "PMPL-1.0",
        "CC-BY-SA-4.0",
        "OR",
        "AND",
        "WITH",
        "(",
        ")",
        "x-1.0",
        "-",
        ".",
        "7",
        "é",
        "@",
    ];
    let mut parsed = 0;
    for seed in 0..CASES * 10 {
        let g = &mut Gen(seed);
        // Half built from the grammar, half word salad.
        let text = if seed % 2 == 0 {
            expression(g, 3)
        } else {
            let salad: Vec<String> = (0..1 + g.below(7)).map(|_| g.pick(&words)).collect();
            salad.join(" ")
        };
        if let Ok(expr) = parse_spdx_expr(&text) {
            let printed = expr.to_string();
            assert_eq!(
                parse_spdx_expr(&printed).ok(),
                Some(expr),
                "{text:?} -> {printed:?}"
            );
            parsed += 1;
        }
    }
    assert!(parsed > 1000, "{parsed}");
}

/// A glob that does not compile matches nothing, so a prohibition over it
/// could never fire. The loader refuses it wherever a glob is allowed.
#[test]
fn malformed_globs_are_refused_everywhere() {
    let base = Rule {
        condition: Condition::True,
        subject: Subject::Repo,
        resource: Resource::File { path: "ok".into() },
        modality: Modality::Prohibition,
        ..rule(&mut Gen(1), "r".into())
    };
    let bad = || "a[".to_string();
    let rules = [
        Rule {
            resource: Resource::File { path: bad() },
            ..base.clone()
        },
        Rule {
            resource: Resource::Manifest { path: bad() },
            ..base.clone()
        },
        Rule {
            subject: Subject::FilePattern {
                patterns: vec![bad()],
            },
            ..base.clone()
        },
        Rule {
            condition: Condition::Not {
                of: Box::new(Condition::RepoHasFile { path: bad() }),
            },
            ..base.clone()
        },
    ];
    for r in rules {
        let json = serde_json::to_string(&policy_of(vec![r.clone()])).unwrap();
        let err = load_policy_str(&json, PolicyFormat::Json).unwrap_err();
        assert!(err.to_string().contains("malformed"), "{r:?}: {err}");
    }
    let json = serde_json::to_string(&policy_of(vec![base])).unwrap();
    assert!(load_policy_str(&json, PolicyFormat::Json).is_ok());
}
