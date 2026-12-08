// SPDX-License-Identifier: MPL-2.0
// Copyright (c) Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// plasma-engine — deterministic, typed policy evaluation.
//
// This crate provides:
// - A typed policy AST (deontic rules over repository subjects and resources)
// - Versioned policy schema loading (TOML and JSON)
// - Fact collection from a repository tree (the only impure module)
// - A pure, total evaluator: Policy × FactSet → Evaluation
// - Human, JSON, and SARIF report rendering
//
// Design contract (see docs/engine-v0-design.adoc): evaluation is
// deterministic and total — identical policy and facts produce identical
// findings in identical order, with no clocks, randomness, or ambient state.

#![forbid(unsafe_code)]

pub mod action;
pub mod apply;
pub mod ast;
pub mod coverage;
pub mod deed;
pub mod diff;
pub mod eval;
pub mod facts;
pub mod finding;
pub mod forensic;
pub mod report;
pub mod schema;

pub use action::{plan, Action, FixContext, ManualItem, Plan, PlannedAction};
pub use apply::{apply, ApplyOptions, ApplyOutcome};
pub use ast::{
    ActionKind, Condition, Modality, Overlay, Policy, PolicyVersion, Resource, Rule, Subject,
};
pub use coverage::{evaluate_checked, verify_coverage, CoverageError};
pub use deed::{parse_deed_ast, DeedAstError, DeedFacts, Workspace};
pub use diff::{diff, FactsDiff, HeaderChange, MetadataChange};
pub use eval::evaluate;
pub use facts::{
    collect, collect_opts, CollectOptions, Coverage, FactError, FactSet, GitFacts, WalkProfile,
    DEEP_SKIP, STANDARD_SKIP,
};
pub use finding::{Evaluation, Finding, FindingStatus, Severity, Summary};
pub use schema::{
    builtin_docs_only, builtin_repo_hygiene, load_policy, load_policy_str, PolicyFormat,
    SchemaError, MIN_SCHEMA_VERSION, SCHEMA_VERSION,
};
