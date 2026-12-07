// SPDX-License-Identifier: MPL-2.0
// Copyright (c) Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// --deed-ast / --no-deed — the CLI's one door for provisioning-deed facts.
//
// Plasma does not parse deeds: it reads the JSON AST the canonical parser
// (metadatastician/standards deed_lint.js --ast-json) emitted. Reading the
// file is the only impure step; the engine's parse_deed_ast is pure.

use anyhow::{bail, Context, Result};
use plasma_engine::{parse_deed_ast, DeedFacts};

/// Resolve the deed input.
///
/// * `--deed-ast FILE` → the parsed facts, or an error for an unreadable
///   file or a malformed AST (never ignored).
/// * `--no-deed` → the caller asserts the repository has no provisioning
///   deed; deed conditions then evaluate as false.
/// * neither, when `needed` (the policy reads deed facts) → an error: a
///   deed-conditioned rule evaluated without deed facts would never apply,
///   which is a silent pass.
pub fn resolve(deed_ast: Option<&str>, no_deed: bool, needed: bool) -> Result<Option<DeedFacts>> {
    match (deed_ast, no_deed) {
        (Some(_), true) => bail!("--deed-ast and --no-deed are mutually exclusive"),
        (Some(file), false) => {
            let json = std::fs::read_to_string(file)
                .with_context(|| format!("cannot read deed AST {file}"))?;
            let facts = parse_deed_ast(&json)
                .with_context(|| format!("deed AST {file} is not a provisioning-deed AST"))?;
            Ok(Some(facts))
        }
        (None, true) => Ok(None),
        (None, false) if needed => bail!(
            "this policy reads provisioning-deed facts: pass --deed-ast FILE \
             (the output of deed_lint.js --ast-json on \
             .machine_readable/descriptiles/provisioning_praxis.deed), or --no-deed \
             to assert the repository has no provisioning deed"
        ),
        (None, false) => Ok(None),
    }
}
