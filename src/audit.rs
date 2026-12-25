// SPDX-License-Identifier: MPL-2.0
// Copyright (c) Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk>
//
// plasma audit — check all source files for correct SPDX headers, using
// the plasma-parser SPDX machinery (real expression parsing, zone-aware
// expectations from .plasma.toml when present).

use anyhow::{Context, Result};
use plasma_parser::audit::header::{has_licence_tag_below_header, insert_header};
use plasma_parser::audit::{scan_repo, AuditStatus};
use plasma_parser::spdx::parse_spdx_expr;
use plasma_parser::zone::boundary::{parse_plasma_toml, ZoneParseError};
use plasma_parser::zone::LicenseMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

/// Run the audit: walk all files, check SPDX headers against the license map.
pub fn run(path: &str, license: &str, fix: bool) -> Result<()> {
    let root = Path::new(path);
    if !root.exists() {
        anyhow::bail!("Path does not exist: {}", path);
    }

    // Zone-aware expectations from .plasma.toml when present; otherwise a
    // flat map with the --license expression as the default.
    let license_map = match parse_plasma_toml(root) {
        Ok(map) => map,
        Err(ZoneParseError::IoError(e)) if e.kind() == ErrorKind::NotFound => LicenseMap {
            root: root.to_path_buf(),
            default_license: parse_spdx_expr(license)
                .map_err(|e| anyhow::anyhow!("invalid --license expression {license:?}: {e}"))?,
            zones: Vec::new(),
        },
        // A zone file that is there but broken must stop the audit: falling
        // back to --license would judge, or with --fix label, every file by
        // a licence the repository did not choose.
        Err(e) => return Err(e).context("cannot use .plasma.toml"),
    };

    let audit = scan_repo(root, &license_map);

    let mut fixed = 0u32;
    for file in &audit.files {
        match file.status {
            AuditStatus::Compliant | AuditStatus::Unreadable => {}
            AuditStatus::MissingHeader if fix => {
                let full_path = root.join(&file.path);
                let ext = file.path.extension().and_then(|e| e.to_str()).unwrap_or("");
                let content = fs::read_to_string(&full_path)
                    .with_context(|| format!("cannot read {}", full_path.display()))?;
                if has_licence_tag_below_header(&content) {
                    println!(
                        "  MANUAL: {} (states a licence below its header lines)",
                        file.path.display()
                    );
                    continue;
                }
                let updated = insert_header(
                    ext,
                    &[
                        format!("SPDX-License-Identifier: {}", file.expected_license),
                        "Copyright (c) 2026 CHANGE-ME".to_string(),
                    ],
                    &content,
                );
                fs::write(&full_path, updated)?;
                println!("  FIXED: {}", file.path.display());
                fixed += 1;
            }
            AuditStatus::MissingHeader => {
                println!("  MISSING: {}", file.path.display());
            }
            AuditStatus::WrongLicense => {
                println!(
                    "  WRONG LICENSE: {} (expected {}, found {})",
                    file.path.display(),
                    file.expected_license,
                    file.actual_header
                        .as_ref()
                        .map(|h| h.to_string())
                        .unwrap_or_else(|| "an unparsable header".to_string())
                );
            }
            AuditStatus::ProprietaryViolation => {
                println!(
                    "  PROPRIETARY ZONE VIOLATION: {} carries {}",
                    file.path.display(),
                    file.actual_header
                        .as_ref()
                        .map(|h| h.to_string())
                        .unwrap_or_default()
                );
            }
            AuditStatus::OpenSourceViolation => {
                println!("  OPEN-SOURCE ZONE VIOLATION: {}", file.path.display());
            }
        }
    }

    let summary = &audit.summary;
    let noncompliant = summary.wrong_license
        + summary.missing_header
        + summary.proprietary_violation
        + summary.open_source_violation;

    println!();
    println!("  Audit results:");
    println!("    Total files:   {}", summary.total_files);
    println!("    Compliant:     {}", summary.compliant);
    println!("    Missing/Wrong: {noncompliant}");
    if fix {
        println!("    Fixed:         {fixed}");
    }
    if summary.unreadable > 0 {
        println!(
            "    Skipped:       {} (binary/unreadable)",
            summary.unreadable
        );
    }
    println!("    Score:         {:.0}%", summary.score * 100.0);

    // --fix only adds missing headers. A wrong licence is never rewritten,
    // so it still fails the audit.
    let remaining = noncompliant - fixed;
    if remaining > 0 {
        println!();
        if fix {
            println!(
                "  {remaining} file(s) need a decision by hand; --fix never changes a licence."
            );
        } else {
            println!("  Run `plasma audit --fix` to add missing headers automatically.");
        }
        // Exit with error code so CI fails.
        std::process::exit(1);
    }

    Ok(())
}
