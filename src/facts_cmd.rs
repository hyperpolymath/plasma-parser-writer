// SPDX-License-Identifier: MPL-2.0
// Copyright (c) Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// plasma facts — dump the deterministic fact snapshot for a repository.
// This is the input the evaluator sees, and the snapshot claim-verification
// tooling can diff before/after an agent run.

use anyhow::{Context, Result};
use plasma_engine::{collect_opts, CollectOptions, WalkProfile};
use std::path::Path;

pub fn run(
    path: &str,
    with_contents: bool,
    with_prose_headers: bool,
    deed_ast: Option<&str>,
    walk: &str,
) -> Result<()> {
    let walk = match walk {
        "standard" => WalkProfile::Standard,
        "deep" => WalkProfile::Deep,
        other => anyhow::bail!("unknown walk {other:?}: use standard or deep"),
    };
    // Without --deed-ast the snapshot is byte-identical to before deed facts
    // existed (the `deed` field is omitted when absent).
    let deed = crate::deed_input::resolve(deed_ast, false, false)?;
    let mut facts = collect_opts(
        Path::new(path),
        &CollectOptions {
            contents: with_contents,
            prose_headers: with_prose_headers,
            walk,
        },
    )
    .with_context(|| format!("failed to collect facts from {path}"))?;
    facts.deed = deed;
    println!("{}", serde_json::to_string_pretty(&facts)?);
    Ok(())
}
