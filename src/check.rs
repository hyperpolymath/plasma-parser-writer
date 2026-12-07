// SPDX-License-Identifier: MPL-2.0
// Copyright (c) Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// plasma check — evaluate a repository against a policy.

use anyhow::{Context, Result};
use plasma_engine::{
    builtin_repo_hygiene, collect_opts, evaluate, load_policy, report, CollectOptions, Severity,
};
use std::path::Path;

/// Exit code for a check with violations at or above the threshold.
pub const EXIT_VIOLATIONS: i32 = 1;

pub struct CheckOptions<'a> {
    pub path: &'a str,
    pub policy: Option<&'a str>,
    pub format: &'a str,
    pub severity: &'a str,
    pub quiet: bool,
    pub verbose: bool,
    pub deed_ast: Option<&'a str>,
    pub no_deed: bool,
}

pub fn run(opts: &CheckOptions) -> Result<i32> {
    let policy = match opts.policy {
        Some(file) => {
            load_policy(Path::new(file)).with_context(|| format!("failed to load policy {file}"))?
        }
        None => builtin_repo_hygiene(),
    };

    // Resolve deed facts before touching the tree: a deed-reading policy
    // with no deed input is refused (exit 2), never a silent pass.
    let deed = crate::deed_input::resolve(opts.deed_ast, opts.no_deed, policy.needs_deed())?;

    // Collect file contents only when the policy actually needs them
    // (a `file-matches-pattern` condition), keeping the common case lean.
    let mut facts = collect_opts(
        Path::new(opts.path),
        &CollectOptions {
            contents: policy.needs_content(),
            prose_headers: policy.needs_prose_headers(),
        },
    )
    .with_context(|| format!("failed to collect facts from {}", opts.path))?;
    facts.deed = deed;

    let evaluation = evaluate(&policy, &facts);

    let threshold = parse_severity(opts.severity)?;

    if !opts.quiet {
        match opts.format {
            "json" => println!("{}", serde_json::to_string_pretty(&evaluation)?),
            "sarif" => println!(
                "{}",
                serde_json::to_string_pretty(&report::to_sarif(&evaluation, opts.verbose))?
            ),
            _ => print!("{}", report::to_human(&evaluation, opts.verbose)),
        }
    }

    Ok(if evaluation.clean_at(threshold) {
        0
    } else {
        EXIT_VIOLATIONS
    })
}

fn parse_severity(s: &str) -> Result<Severity> {
    match s {
        "error" => Ok(Severity::Error),
        "warning" => Ok(Severity::Warning),
        "info" => Ok(Severity::Info),
        other => anyhow::bail!("unknown severity {other:?}: use error, warning, or info"),
    }
}
