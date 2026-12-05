//! `youki resource-limits`: expand and validate a layered resource-limit chain
//! and print the `layer × limit item × effective value` table.
//!
//! This command is the standalone, side-effect-free view of the same engine
//! that runs during `youki create`/`youki run`. It never creates a container
//! or touches cgroups.

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::{Args, ValueEnum};
use libcontainer::oci_spec::runtime::Spec;
use libcontainer::resource_limits::{ResourceLimitChain, ResourceLimitExpansion};

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub enum OutputFormat {
    /// Render the expanded table as aligned text.
    #[default]
    Table,
    /// Print the full expansion report as pretty JSON.
    Json,
}

/// Expand a hierarchical resource-limit inheritance chain and print the
/// effective values.
#[derive(Args, Debug)]
pub struct ResourceLimits {
    /// JSON file describing the hierarchical resource-limit inheritance chain.
    ///
    /// The document is either a bare array of layers in root-to-leaf order or
    /// an object with optional `target` and `layers` (with `parent` links).
    #[arg(long, conflicts_with = "bundle")]
    pub chain: Option<PathBuf>,

    /// OCI bundle directory containing `config.json`.
    ///
    /// The hierarchy is read from the `youki.dev/resource-limit-hierarchy`
    /// annotation when present, and the existing `process.rlimits` are
    /// appended as the innermost compatibility layer.
    #[arg(long)]
    pub bundle: Option<PathBuf>,

    /// Output format for the expanded table.
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,

    /// Also write the expanded report as JSON to this path.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

pub fn resource_limits(args: ResourceLimits) -> Result<()> {
    let expansion = load_expansion(&args)?;

    if let Some(report_path) = &args.output {
        expansion.write_json(report_path)?;
    }

    match args.format {
        OutputFormat::Table => print!("{}", expansion.render_table()),
        OutputFormat::Json => println!("{}", expansion.to_json()?),
    }

    Ok(())
}

fn load_expansion(args: &ResourceLimits) -> Result<ResourceLimitExpansion> {
    match (&args.chain, &args.bundle) {
        (Some(chain_path), _) => Ok(ResourceLimitChain::load(chain_path)?.expand()?),
        (None, Some(bundle)) => {
            let config_path = bundle.join("config.json");
            let mut spec = Spec::load(&config_path)?;
            Ok(libcontainer::resource_limits::prepare_oci_spec(
                &mut spec, None,
            )?)
        }
        (None, None) => {
            bail!("either --chain <CHAIN.json> or --bundle <BUNDLE> must be provided")
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn sample_chain() -> serde_json::Value {
        serde_json::json!([
            {"id": "host", "limits": {"RLIMIT_NOFILE": {"soft": 4096, "hard": 8192}}},
            {"id": "container", "limits": {"RLIMIT_NOFILE": {"soft": 1024, "hard": 2048}}}
        ])
    }

    #[test]
    fn command_expands_chain_and_writes_json_report() {
        let directory = tempdir().unwrap();
        let chain_path = directory.path().join("chain.json");
        std::fs::write(&chain_path, sample_chain().to_string()).unwrap();
        let report_path = directory.path().join("report.json");

        let args = ResourceLimits {
            chain: Some(chain_path),
            bundle: None,
            format: OutputFormat::Json,
            output: Some(report_path.clone()),
        };
        resource_limits(args).unwrap();

        let report: ResourceLimitExpansion =
            serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
        assert_eq!(report.layer_count, 2);
        assert_eq!(
            report.effective_pair("RLIMIT_NOFILE"),
            Some(libcontainer::resource_limits::LimitPair::new(1024, 2048))
        );
    }

    #[test]
    fn command_rejects_relaxing_child_with_error() {
        let directory = tempdir().unwrap();
        let chain_path = directory.path().join("chain.json");
        std::fs::write(
            &chain_path,
            serde_json::json!([
                {"id": "root", "limits": {"RLIMIT_NOFILE": {"soft": 512, "hard": 1024}}},
                {"id": "child", "limits": {"RLIMIT_NOFILE": {"soft": 2048, "hard": 4096}}}
            ])
            .to_string(),
        )
        .unwrap();

        let args = ResourceLimits {
            chain: Some(chain_path),
            bundle: None,
            format: OutputFormat::Table,
            output: None,
        };
        let error = resource_limits(args).unwrap_err();
        assert!(error.to_string().contains("relaxes the inherited ceiling"));
    }

    #[test]
    fn command_requires_chain_or_bundle() {
        let args = ResourceLimits {
            chain: None,
            bundle: None,
            format: OutputFormat::Table,
            output: None,
        };
        assert!(resource_limits(args).is_err());
    }
}
