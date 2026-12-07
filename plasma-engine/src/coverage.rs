// SPDX-License-Identifier: MPL-2.0
// Copyright (c) Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// Walk coverage — a rule never evaluates over a narrower walk than it
// declares.
//
// A rule may declare `requires_walk`. Collection runs the strongest walk
// any loaded rule requires (`Policy::required_walk`). When facts come from
// elsewhere (`plasma check --facts FILE`), the snapshot's recorded coverage
// is checked here before evaluation: a snapshot that covers less than a
// rule needs, or whose recorded skip set disagrees with its profile, is a
// typed error. Pure: a function of the policy and the fact set.

use crate::ast::Policy;
use crate::eval::{effective_rules, evaluate};
use crate::facts::{FactSet, WalkProfile};
use crate::finding::Evaluation;
use thiserror::Error;

/// Why a fact set cannot be evaluated under a policy.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoverageError {
    #[error(
        "rule {rule_id} requires the {required} walk, but the facts cover only the \
         {actual} walk; collect with `--walk {required}`"
    )]
    Insufficient {
        rule_id: String,
        required: WalkProfile,
        actual: WalkProfile,
    },
    #[error(
        "facts record the {walk} walk with skip set {found:?}, but that walk skips \
         {expected:?}; the snapshot's coverage claim is inconsistent"
    )]
    Inconsistent {
        walk: WalkProfile,
        expected: Vec<String>,
        found: Vec<String>,
    },
}

/// Check that `facts` cover every walk an effective rule of `policy`
/// requires, and that the recorded coverage is self-consistent.
pub fn verify_coverage(policy: &Policy, facts: &FactSet) -> Result<(), CoverageError> {
    if let Some(c) = &facts.coverage {
        let expected = c.walk.skipped();
        if c.skipped != expected {
            return Err(CoverageError::Inconsistent {
                walk: c.walk,
                expected,
                found: c.skipped.clone(),
            });
        }
    }
    let actual = facts.walk();
    // Effective rules only: an overridden rule is never evaluated.
    for (rule, _) in effective_rules(policy) {
        if let Some(required) = rule.requires_walk {
            if actual < required {
                return Err(CoverageError::Insufficient {
                    rule_id: rule.id.clone(),
                    required,
                    actual,
                });
            }
        }
    }
    Ok(())
}

/// [`evaluate`], refused unless the facts cover what every effective rule
/// requires. The CLI evaluates only through this function.
pub fn evaluate_checked(policy: &Policy, facts: &FactSet) -> Result<Evaluation, CoverageError> {
    verify_coverage(policy, facts)?;
    Ok(evaluate(policy, facts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::Coverage;
    use crate::schema::{load_policy_str, PolicyFormat};
    use std::collections::{BTreeMap, BTreeSet};

    fn facts(coverage: Option<Coverage>) -> FactSet {
        FactSet {
            root: "r".into(),
            files: BTreeSet::from(["a.rs".to_string()]),
            spdx_headers: BTreeMap::new(),
            metadata: BTreeMap::new(),
            git: Default::default(),
            file_contents: BTreeMap::new(),
            deed: None,
            coverage,
        }
    }

    fn policy(requires: &str) -> Policy {
        load_policy_str(
            &format!(
                r#"
schema_version = {{ major = 0, minor = 3 }}
id = "t"
version = {{ major = 1, minor = 0 }}

[[rules]]
id = "r"
modality = "prohibition"
subject = {{ type = "file-pattern", patterns = ["**/*.rs"] }}
resource = {{ type = "subject-file" }}
action = {{ type = "present" }}
{requires}
"#
            ),
            PolicyFormat::Toml,
        )
        .unwrap()
    }

    #[test]
    fn deep_rule_refuses_standard_facts() {
        let p = policy(r#"requires_walk = "deep""#);
        let err = evaluate_checked(&p, &facts(None)).unwrap_err();
        assert_eq!(
            err,
            CoverageError::Insufficient {
                rule_id: "r".into(),
                required: WalkProfile::Deep,
                actual: WalkProfile::Standard,
            }
        );
        // Control: deep facts satisfy it.
        assert!(evaluate_checked(&p, &facts(Some(Coverage::of(WalkProfile::Deep)))).is_ok());
    }

    #[test]
    fn no_requirement_accepts_any_coverage() {
        let p = policy("");
        assert_eq!(p.required_walk(), WalkProfile::Standard);
        assert!(evaluate_checked(&p, &facts(None)).is_ok());
        assert!(evaluate_checked(&p, &facts(Some(Coverage::of(WalkProfile::Deep)))).is_ok());
    }

    #[test]
    fn inconsistent_coverage_claim_refused() {
        let p = policy("");
        let mut c = Coverage::of(WalkProfile::Deep);
        c.skipped.push("src".into());
        assert!(matches!(
            evaluate_checked(&p, &facts(Some(c))),
            Err(CoverageError::Inconsistent { .. })
        ));
        // A snapshot claiming deep with the standard skip set is refused too.
        let forged = Coverage {
            walk: WalkProfile::Deep,
            skipped: WalkProfile::Standard.skipped(),
        };
        assert!(matches!(
            evaluate_checked(&p, &facts(Some(forged))),
            Err(CoverageError::Inconsistent { .. })
        ));
    }

    #[test]
    fn checked_equals_unchecked_when_covered() {
        let p = policy(r#"requires_walk = "deep""#);
        let f = facts(Some(Coverage::of(WalkProfile::Deep)));
        assert_eq!(evaluate_checked(&p, &f).unwrap(), evaluate(&p, &f));
    }
}
