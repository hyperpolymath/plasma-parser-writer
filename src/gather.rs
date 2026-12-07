// SPDX-License-Identifier: MPL-2.0
// Copyright (c) Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// Fact gathering for `plasma check` and `plasma fix`: collect from the tree
// with everything the policy needs (contents, prose headers, the strongest
// walk any rule requires), or load a snapshot (`check --facts FILE`) and
// refuse it when it cannot show it covers what the policy needs.

use anyhow::{bail, Context, Result};
use plasma_engine::{collect_opts, CollectOptions, FactSet, Policy};
use std::path::Path;

/// Where facts come from.
pub enum Source<'a> {
    /// Walk the tree at this path.
    Tree(&'a str),
    /// Load a snapshot written by `plasma facts`.
    Snapshot(&'a str),
}

/// Gather facts for `policy`. The result still has to pass
/// `plasma_engine::evaluate_checked`, which refuses a snapshot whose
/// recorded walk is narrower than a rule requires.
pub fn gather(
    policy: &Policy,
    source: Source,
    deed_ast: Option<&str>,
    no_deed: bool,
) -> Result<FactSet> {
    match source {
        Source::Tree(path) => {
            // Resolve deed facts before touching the tree: a deed-reading
            // policy with no deed input is refused (exit 2), never a silent
            // pass.
            let deed = crate::deed_input::resolve(deed_ast, no_deed, policy.needs_deed())?;
            let mut facts = collect_opts(
                Path::new(path),
                &CollectOptions {
                    contents: policy.needs_content(),
                    prose_headers: policy.needs_prose_headers(),
                    // The strongest walk any rule declares: never narrower.
                    walk: policy.required_walk(),
                },
            )
            .with_context(|| format!("failed to collect facts from {path}"))?;
            facts.deed = deed;
            Ok(facts)
        }
        Source::Snapshot(file) => {
            // A snapshot does not record whether file contents or prose
            // headers were collected, so a policy that needs them cannot be
            // shown to be covered: refuse rather than read absence as "no
            // match".
            if policy.needs_content() {
                bail!(
                    "--facts: this policy uses file-matches-pattern, and a snapshot does \
                     not record whether file contents were collected; check the tree instead"
                );
            }
            if policy.needs_prose_headers() {
                bail!(
                    "--facts: this policy checks prose-file headers, and a snapshot does \
                     not record whether they were collected; check the tree instead"
                );
            }
            let json = std::fs::read_to_string(file)
                .with_context(|| format!("cannot read facts snapshot {file}"))?;
            let mut facts: FactSet = serde_json::from_str(&json)
                .with_context(|| format!("{file} is not a plasma facts snapshot"))?;
            match (&facts.deed, deed_ast, no_deed) {
                (Some(_), Some(_), _) => bail!(
                    "--deed-ast given, but snapshot {file} already carries deed facts; \
                     pass one source of deed facts"
                ),
                (Some(_), None, true) => {
                    bail!("--no-deed given, but snapshot {file} carries deed facts")
                }
                (Some(_), None, false) => {}
                (None, _, _) => {
                    facts.deed =
                        crate::deed_input::resolve(deed_ast, no_deed, policy.needs_deed())?;
                }
            }
            Ok(facts)
        }
    }
}
