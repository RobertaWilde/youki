//! Hierarchical resource-limit inheritance and strict tightening.
//!
//! A chain is ordered from the outermost layer (root) to the innermost layer
//! (the container). Each limit item carries an optional soft and hard ceiling.
//! A layer may omit an item or a field to inherit the current effective value.
//! A declared value may only keep or tighten the inherited ceiling; a wider
//! value is rejected during container creation.
//!
//! The expansion is a deterministic `layer × limit item` table. The same report
//! is serialized as JSON and can be rendered as a text table. OCI
//! `process.rlimits` are adapted as the final compatibility layer.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use oci_spec::runtime::{PosixRlimit, PosixRlimitBuilder, PosixRlimitType, Spec};
use serde::{Deserialize, Serialize};

/// Sentinel used by Linux rlimit APIs for an unlimited ceiling.
pub const UNLIMITED: u64 = u64::MAX;

/// OCI annotation carrying an inline [`ResourceLimitChain`] JSON document.
pub const HIERARCHY_ANNOTATION: &str = "youki.dev/resource-limit-hierarchy";

/// Default report file written inside the container state directory.
pub const REPORT_FILENAME: &str = "resource-limits.json";

/// Synthetic layer id used for the flat OCI `process.rlimits` compatibility
/// layer.
pub const OCI_RLIMIT_LAYER_ID: &str = "oci:process.rlimits";

#[derive(Debug, thiserror::Error)]
pub enum ResourceLimitError {
    #[error("duplicate resource-limit layer id {0:?}")]
    DuplicateLayer(String),
    #[error("layer {layer:?} references missing parent {parent:?}")]
    MissingParent { layer: String, parent: String },
    #[error("resource-limit inheritance chain contains a cycle: {}", cycle.join(" -> "))]
    Cycle { cycle: Vec<String> },
    #[error("resource-limit chain target {0:?} was not found")]
    MissingTarget(String),
    #[error("multiple leaf layers exist; set ResourceLimitChain.target explicitly: {0:?}")]
    MultipleTargets(Vec<String>),
    #[error("layer {layer:?} is not reachable from the selected inheritance target")]
    DisconnectedLayer { layer: String },
    #[error(
        "invalid soft/hard limits for item {item:?} in layer {layer:?}: soft {soft} is greater than hard {hard}"
    )]
    SoftGreaterThanHard {
        item: String,
        layer: String,
        soft: u64,
        hard: u64,
    },
    #[error(
        "layer {layer:?} item {item:?} {field} limit relaxes the inherited ceiling: inherited {inherited}, requested {requested}"
    )]
    Relaxation {
        layer: String,
        item: String,
        field: &'static str,
        inherited: u64,
        requested: u64,
    },
    #[error("duplicate resource-limit item {item:?} in layer {layer:?}")]
    DuplicateItem { item: String, layer: String },
    #[error("unsupported OCI rlimit type {0:?}")]
    UnsupportedOciItem(String),
    #[error("invalid resource-limit chain encoding: {0}")]
    InvalidEncoding(String),
    #[error("failed to read resource-limit chain {path}: {source}")]
    ReadChain {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write resource-limit report {path}: {source}")]
    WriteReport {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    OciSpec(#[from] oci_spec::OciSpecError),
}

pub type Result<T> = std::result::Result<T, ResourceLimitError>;

/// A soft/hard ceiling pair. `u64::MAX` represents the Linux unlimited value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitPair {
    pub soft: u64,
    pub hard: u64,
}

impl LimitPair {
    pub const fn unlimited() -> Self {
        Self {
            soft: UNLIMITED,
            hard: UNLIMITED,
        }
    }

    pub const fn new(soft: u64, hard: u64) -> Self {
        Self { soft, hard }
    }
}

/// One layer's declaration for one limit item. Missing fields inherit the
/// current effective field value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitDeclaration {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard: Option<u64>,
}

impl LimitDeclaration {
    pub fn pair(soft: u64, hard: u64) -> Self {
        Self {
            soft: Some(soft),
            hard: Some(hard),
        }
    }
}

/// One layer in a resource-limit inheritance chain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimitLayer {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default)]
    pub limits: BTreeMap<String, LimitDeclaration>,
}

impl ResourceLimitLayer {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            parent: None,
            limits: BTreeMap::new(),
        }
    }

    pub fn with_parent(mut self, parent: impl Into<String>) -> Self {
        self.parent = Some(parent.into());
        self
    }

    pub fn with_limit(mut self, item: impl Into<String>, soft: u64, hard: u64) -> Self {
        self.limits
            .insert(item.into(), LimitDeclaration::pair(soft, hard));
        self
    }

    pub fn with_declaration(
        mut self,
        item: impl Into<String>,
        declaration: LimitDeclaration,
    ) -> Self {
        self.limits.insert(item.into(), declaration);
        self
    }

    /// Declares a single ceiling value for an item that has no separate soft
    /// counterpart (for example a scalar cgroup cap such as `pids.max`).
    ///
    /// The value is stored as both the soft and hard ceiling so the invariant
    /// `soft <= hard` holds from the first layer.
    pub fn with_cap(mut self, item: impl Into<String>, value: u64) -> Self {
        self.limits
            .insert(item.into(), LimitDeclaration::pair(value, value));
        self
    }
}

/// A resource-limit inheritance chain.
///
/// When every layer omits `parent`, `layers` is interpreted in root-to-leaf
/// order. When parent links are present, `target` selects the innermost layer;
/// without a target the unique childless layer is selected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimitChain {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub layers: Vec<ResourceLimitLayer>,
}

impl ResourceLimitChain {
    pub fn linear(layers: Vec<ResourceLimitLayer>) -> Self {
        Self {
            target: None,
            layers,
        }
    }

    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    pub fn parse(input: &str) -> Result<Self> {
        let value: serde_json::Value = serde_json::from_str(input)?;
        if value.is_array() {
            let layers: Vec<ResourceLimitLayer> = serde_json::from_value(value)?;
            return Ok(Self::linear(layers));
        }

        Ok(serde_json::from_value(value)?)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let bytes = std::fs::read(path).map_err(|source| ResourceLimitError::ReadChain {
            path: path.to_path_buf(),
            source,
        })?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|err| ResourceLimitError::InvalidEncoding(err.to_string()))?;
        Self::parse(text)
    }

    /// Resolves parent links and returns layers in root-to-leaf order.
    pub fn ordered_layers(&self) -> Result<Vec<&ResourceLimitLayer>> {
        if self.layers.is_empty() {
            return Ok(Vec::new());
        }

        if !self.layers.iter().any(|layer| layer.parent.is_some()) {
            return Ok(self.layers.iter().collect());
        }

        let mut by_id: HashMap<&str, &ResourceLimitLayer> =
            HashMap::with_capacity(self.layers.len());
        for layer in &self.layers {
            if by_id.insert(layer.id.as_str(), layer).is_some() {
                return Err(ResourceLimitError::DuplicateLayer(layer.id.clone()));
            }
        }

        for layer in &self.layers {
            if let Some(parent) = &layer.parent
                && !by_id.contains_key(parent.as_str())
            {
                return Err(ResourceLimitError::MissingParent {
                    layer: layer.id.clone(),
                    parent: parent.clone(),
                });
            }
        }

        let target = match &self.target {
            Some(target) => target.clone(),
            None => {
                let parent_references: HashSet<&str> = self
                    .layers
                    .iter()
                    .filter_map(|layer| layer.parent.as_deref())
                    .collect();
                let leaves: Vec<&str> = self
                    .layers
                    .iter()
                    .map(|layer| layer.id.as_str())
                    .filter(|id| !parent_references.contains(id))
                    .collect();
                match leaves.len() {
                    1 => leaves[0].to_owned(),
                    0 => self.layers[0].id.clone(),
                    _ => {
                        return Err(ResourceLimitError::MultipleTargets(
                            leaves.into_iter().map(str::to_owned).collect(),
                        ));
                    }
                }
            }
        };

        if !by_id.contains_key(target.as_str()) {
            return Err(ResourceLimitError::MissingTarget(target));
        }

        let mut path: Vec<String> = Vec::new();
        let mut ordered_reversed: Vec<&ResourceLimitLayer> = Vec::with_capacity(self.layers.len());
        let mut current = Some(target);

        while let Some(id) = current {
            if let Some(position) = path.iter().position(|seen| seen == &id) {
                let mut cycle = path[position..].to_vec();
                cycle.push(id);
                return Err(ResourceLimitError::Cycle { cycle });
            }

            path.push(id.clone());
            let layer = by_id[id.as_str()];
            ordered_reversed.push(layer);
            current = layer.parent.clone();
        }

        if ordered_reversed.len() != self.layers.len() {
            let reachable: HashSet<&str> = path.iter().map(String::as_str).collect();
            let disconnected = self
                .layers
                .iter()
                .map(|layer| layer.id.as_str())
                .find(|id| !reachable.contains(id))
                .map(str::to_owned)
                .unwrap_or_default();
            return Err(ResourceLimitError::DisconnectedLayer {
                layer: disconnected,
            });
        }

        ordered_reversed.reverse();
        Ok(ordered_reversed)
    }

    pub fn expand(&self) -> Result<ResourceLimitExpansion> {
        let ordered = self.ordered_layers()?;
        expand_layer_refs(&ordered)
    }
}

/// One row in the required `layer × limit item × effective value` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimitRow {
    /// One-based position in root-to-leaf order.
    pub layer_index: usize,
    pub layer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub item: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_soft: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_hard: Option<u64>,
    pub effective_soft: u64,
    pub effective_hard: u64,
    /// Whether this layer changed at least one effective field for this item.
    pub tightened: bool,
}

/// Final effective value for one limit item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveResourceLimit {
    pub item: String,
    pub soft: u64,
    pub hard: u64,
}

/// The complete expanded inheritance table and final effective limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimitExpansion {
    pub layer_count: usize,
    pub item_count: usize,
    pub rows: Vec<ResourceLimitRow>,
    pub effective_limits: Vec<EffectiveResourceLimit>,
}

impl ResourceLimitExpansion {
    pub fn effective_pair(&self, item: &str) -> Option<LimitPair> {
        self.effective_limits
            .iter()
            .find(|limit| limit.item == item)
            .map(|limit| LimitPair::new(limit.soft, limit.hard))
    }

    /// Converts recognized OCI `RLIMIT_*` items into OCI rlimit values.
    pub fn oci_rlimits(&self) -> Result<Vec<PosixRlimit>> {
        let mut rlimits = Vec::with_capacity(self.effective_limits.len());
        for limit in &self.effective_limits {
            let typ = limit
                .item
                .parse::<PosixRlimitType>()
                .map_err(|_| ResourceLimitError::UnsupportedOciItem(limit.item.clone()))?;
            let rlimit = PosixRlimitBuilder::default()
                .typ(typ)
                .soft(limit.soft)
                .hard(limit.hard)
                .build()?;
            rlimits.push(rlimit);
        }
        Ok(rlimits)
    }

    /// Renders the expanded chain as a aligned text table.
    pub fn render_table(&self) -> String {
        const HEADERS: [&str; 6] = [
            "layer",
            "limit_item",
            "declared_soft",
            "declared_hard",
            "effective_soft",
            "effective_hard",
        ];

        let table_rows: Vec<Vec<String>> = self
            .rows
            .iter()
            .map(|row| {
                vec![
                    row.layer.clone(),
                    row.item.clone(),
                    display_optional(row.declared_soft),
                    display_optional(row.declared_hard),
                    row.effective_soft.to_string(),
                    row.effective_hard.to_string(),
                ]
            })
            .collect();

        let widths: Vec<usize> = HEADERS
            .iter()
            .enumerate()
            .map(|(index, header)| {
                table_rows
                    .iter()
                    .map(|row| row[index].chars().count())
                    .max()
                    .unwrap_or(0)
                    .max(header.chars().count())
            })
            .collect();

        let mut output = String::new();
        let header_cells: Vec<String> = HEADERS
            .iter()
            .zip(&widths)
            .map(|(header, width)| format!(" {header:<width$} "))
            .collect();
        let _ = writeln!(output, "|{}|", header_cells.join("|"));
        let separator: Vec<String> = widths.iter().map(|width| "-".repeat(width + 2)).collect();
        let _ = writeln!(output, "|{}|", separator.join("|"));

        for row in &table_rows {
            let cells: Vec<String> = row
                .iter()
                .zip(&widths)
                .map(|(cell, width)| format!(" {cell:<width$} "))
                .collect();
            let _ = writeln!(output, "|{}|", cells.join("|"));
        }

        output
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn write_json(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|source| ResourceLimitError::WriteReport {
                path: path.to_path_buf(),
                source,
            })?;
        }

        let json = self.to_json()?;
        std::fs::write(path, json).map_err(|source| ResourceLimitError::WriteReport {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    }
}

/// Expands an ordered root-to-leaf slice of layers.
pub fn expand_layers(layers: &[ResourceLimitLayer]) -> Result<ResourceLimitExpansion> {
    let references: Vec<&ResourceLimitLayer> = layers.iter().collect();
    expand_layer_refs(&references)
}

fn expand_layer_refs(layers: &[&ResourceLimitLayer]) -> Result<ResourceLimitExpansion> {
    let mut items: BTreeSet<String> = BTreeSet::new();
    for layer in layers {
        items.extend(layer.limits.keys().cloned());
    }

    let mut effective: BTreeMap<String, LimitPair> = BTreeMap::new();
    let mut rows = Vec::with_capacity(layers.len().saturating_mul(items.len()));

    for (layer_index, layer) in layers.iter().enumerate() {
        for item in &items {
            let declaration = layer.limits.get(item);
            let inherited = effective
                .get(item)
                .copied()
                .unwrap_or_else(LimitPair::unlimited);
            let mut next = inherited;
            let mut declared_soft = None;
            let mut declared_hard = None;

            if let Some(declaration) = declaration {
                if let Some(soft) = declaration.soft {
                    declared_soft = Some(soft);
                    if soft > inherited.soft {
                        return Err(ResourceLimitError::Relaxation {
                            layer: layer.id.clone(),
                            item: item.clone(),
                            field: "soft",
                            inherited: inherited.soft,
                            requested: soft,
                        });
                    }
                    next.soft = soft;
                }

                if let Some(hard) = declaration.hard {
                    declared_hard = Some(hard);
                    if hard > inherited.hard {
                        return Err(ResourceLimitError::Relaxation {
                            layer: layer.id.clone(),
                            item: item.clone(),
                            field: "hard",
                            inherited: inherited.hard,
                            requested: hard,
                        });
                    }
                    next.hard = hard;
                }

                if let (Some(soft), Some(hard)) = (declaration.soft, declaration.hard)
                    && soft > hard
                {
                    return Err(ResourceLimitError::SoftGreaterThanHard {
                        item: item.clone(),
                        layer: layer.id.clone(),
                        soft,
                        hard,
                    });
                }
            }

            if next.soft > next.hard {
                return Err(ResourceLimitError::SoftGreaterThanHard {
                    item: item.clone(),
                    layer: layer.id.clone(),
                    soft: next.soft,
                    hard: next.hard,
                });
            }

            let tightened = next != inherited;
            effective.insert(item.clone(), next);
            rows.push(ResourceLimitRow {
                layer_index: layer_index + 1,
                layer: layer.id.clone(),
                parent: layer.parent.clone(),
                item: item.clone(),
                declared_soft,
                declared_hard,
                effective_soft: next.soft,
                effective_hard: next.hard,
                tightened,
            });
        }
    }

    let effective_limits: Vec<EffectiveResourceLimit> = items
        .into_iter()
        .map(|item| {
            let pair = effective[&item];
            EffectiveResourceLimit {
                item,
                soft: pair.soft,
                hard: pair.hard,
            }
        })
        .collect();

    Ok(ResourceLimitExpansion {
        layer_count: layers.len(),
        item_count: effective_limits.len(),
        rows,
        effective_limits,
    })
}

fn display_optional(value: Option<u64>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "-".to_owned())
}

/// Reads an inline chain from the OCI annotation, if present.
pub fn chain_from_spec(spec: &Spec) -> Result<Option<ResourceLimitChain>> {
    let Some(annotations) = spec.annotations() else {
        return Ok(None);
    };
    let Some(raw) = annotations.get(HIERARCHY_ANNOTATION) else {
        return Ok(None);
    };
    Ok(Some(ResourceLimitChain::parse(raw)?))
}

/// Validates and expands the hierarchy for an OCI spec, then writes the
/// effective `RLIMIT_*` values back into `process.rlimits`.
///
/// `chain_path` optionally points to a JSON chain file and takes precedence
/// over the OCI annotation. Existing OCI rlimits are always appended as the
/// innermost compatibility layer.
pub fn prepare_oci_spec(
    spec: &mut Spec,
    chain_path: Option<&Path>,
) -> Result<ResourceLimitExpansion> {
    let mut layers = if let Some(path) = chain_path {
        ResourceLimitChain::load(path)?
            .ordered_layers()?
            .into_iter()
            .cloned()
            .collect()
    } else if let Some(chain) = chain_from_spec(spec)? {
        chain.ordered_layers()?.into_iter().cloned().collect()
    } else {
        Vec::new()
    };

    append_oci_rlimit_layer(spec, &mut layers)?;

    let expansion = expand_layers(&layers)?;
    apply_effective_rlimits(spec, &expansion)?;

    Ok(expansion)
}

/// Writes the effective items that map to POSIX rlimits back into the OCI
/// process configuration.
///
/// Items whose names are not `RLIMIT_*` (for example cgroup-style cap names
/// used by a custom hierarchy) are ignored by this OCI rlimit bridge instead
/// of failing the whole container creation. A name that looks like an rlimit
/// but cannot be parsed is still reported as an error so typos are caught.
/// When no effective rlimit item exists the original `process.rlimits` field
/// is left untouched, keeping plain OCI configs byte-for-byte semantically
/// compatible.
fn apply_effective_rlimits(spec: &mut Spec, expansion: &ResourceLimitExpansion) -> Result<()> {
    let Some(process) = spec.process_mut() else {
        return Ok(());
    };

    let mut rlimits = Vec::with_capacity(expansion.effective_limits.len());
    for limit in &expansion.effective_limits {
        match limit.item.parse::<PosixRlimitType>() {
            Ok(typ) => {
                let rlimit = PosixRlimitBuilder::default()
                    .typ(typ)
                    .soft(limit.soft)
                    .hard(limit.hard)
                    .build()?;
                rlimits.push(rlimit);
            }
            Err(_) if limit.item.starts_with("RLIMIT_") => {
                return Err(ResourceLimitError::UnsupportedOciItem(limit.item.clone()));
            }
            Err(_) => {}
        }
    }

    if !rlimits.is_empty() {
        process.set_rlimits(Some(rlimits));
    }
    Ok(())
}

fn append_oci_rlimit_layer(spec: &Spec, layers: &mut Vec<ResourceLimitLayer>) -> Result<()> {
    let Some(process) = spec.process() else {
        return Ok(());
    };
    let Some(rlimits) = process.rlimits() else {
        return Ok(());
    };

    let mut limits = BTreeMap::new();
    for rlimit in rlimits {
        let item = rlimit.typ().to_string();
        let declaration = LimitDeclaration::pair(rlimit.soft(), rlimit.hard());
        if limits.insert(item.clone(), declaration).is_some() {
            return Err(ResourceLimitError::DuplicateItem {
                item,
                layer: OCI_RLIMIT_LAYER_ID.to_owned(),
            });
        }
    }

    if !limits.is_empty() {
        layers.push(ResourceLimitLayer {
            id: OCI_RLIMIT_LAYER_ID.to_owned(),
            parent: None,
            limits,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use oci_spec::runtime::{PosixRlimitBuilder, PosixRlimitType, ProcessBuilder, SpecBuilder};
    use tempfile::tempdir;

    use super::*;

    fn nofile(soft: u64, hard: u64) -> ResourceLimitLayer {
        ResourceLimitLayer::new("layer").with_limit("RLIMIT_NOFILE", soft, hard)
    }

    #[test]
    fn linear_chain_inherits_missing_items_and_takes_strictest_values() {
        let chain = ResourceLimitChain::linear(vec![
            ResourceLimitLayer::new("root").with_limit("RLIMIT_NOFILE", 1024, 4096),
            ResourceLimitLayer::new("middle").with_limit("RLIMIT_NOFILE", 512, 2048),
            ResourceLimitLayer::new("leaf"),
        ]);

        let expansion = chain.expand().unwrap();
        assert_eq!(expansion.layer_count, 3);
        assert_eq!(expansion.item_count, 1);
        assert_eq!(expansion.rows.len(), 3);

        let final_limit = expansion.effective_pair("RLIMIT_NOFILE").unwrap();
        assert_eq!(final_limit, LimitPair::new(512, 2048));

        let missing_row = &expansion.rows[2];
        assert_eq!(missing_row.layer, "leaf");
        assert_eq!(missing_row.declared_soft, None);
        assert_eq!(missing_row.declared_hard, None);
        assert_eq!(
            (missing_row.effective_soft, missing_row.effective_hard),
            (512, 2048)
        );
        assert!(!missing_row.tightened);

        let rlimits = expansion.oci_rlimits().unwrap();
        assert_eq!(rlimits.len(), 1);
        assert_eq!(rlimits[0].typ(), PosixRlimitType::RlimitNofile);
        assert_eq!(rlimits[0].soft(), 512);
        assert_eq!(rlimits[0].hard(), 2048);
    }

    #[test]
    fn child_relaxation_is_rejected_at_expansion() {
        let chain = ResourceLimitChain::linear(vec![
            nofile(512, 2048),
            ResourceLimitLayer::new("relaxing").with_limit("RLIMIT_NOFILE", 1024, 4096),
        ]);

        let error = chain.expand().unwrap_err();
        assert!(matches!(
            error,
            ResourceLimitError::Relaxation {
                field: "soft",
                inherited: 512,
                requested: 1024,
                ..
            }
        ));
        assert!(error.to_string().contains("relaxes the inherited ceiling"));
    }

    #[test]
    fn child_hard_relaxation_is_rejected_even_if_soft_is_tighter() {
        let chain = ResourceLimitChain::linear(vec![
            ResourceLimitLayer::new("root").with_limit("RLIMIT_NOFILE", 100, 200),
            ResourceLimitLayer::new("child").with_limit("RLIMIT_NOFILE", 50, 300),
        ]);

        let error = chain.expand().unwrap_err();
        assert!(matches!(
            error,
            ResourceLimitError::Relaxation {
                field: "hard",
                inherited: 200,
                requested: 300,
                ..
            }
        ));
    }

    #[test]
    fn soft_greater_than_hard_is_rejected_in_declaration_and_merger() {
        let invalid_declaration = ResourceLimitChain::linear(vec![nofile(2048, 1024)]);
        let error = invalid_declaration.expand().unwrap_err();
        assert!(matches!(
            error,
            ResourceLimitError::SoftGreaterThanHard {
                soft: 2048,
                hard: 1024,
                ..
            }
        ));

        let merged_inconsistency = ResourceLimitChain::linear(vec![
            ResourceLimitLayer::new("root").with_limit("RLIMIT_NOFILE", 100, 200),
            ResourceLimitLayer::new("child").with_declaration(
                "RLIMIT_NOFILE",
                LimitDeclaration {
                    soft: None,
                    hard: Some(50),
                },
            ),
        ]);
        let error = merged_inconsistency.expand().unwrap_err();
        assert!(matches!(
            error,
            ResourceLimitError::SoftGreaterThanHard {
                soft: 100,
                hard: 50,
                ..
            }
        ));
    }

    #[test]
    fn parent_cycle_is_detected_with_path() {
        let chain = ResourceLimitChain {
            target: Some("a".to_owned()),
            layers: vec![
                ResourceLimitLayer::new("a")
                    .with_parent("b")
                    .with_limit("item", 10, 20),
                ResourceLimitLayer::new("b")
                    .with_parent("a")
                    .with_limit("item", 8, 16),
            ],
        };

        let error = chain.expand().unwrap_err();
        assert!(
            matches!(error, ResourceLimitError::Cycle { cycle } if cycle == vec!["a", "b", "a"])
        );
    }

    #[test]
    fn self_cycle_is_detected() {
        let chain = ResourceLimitChain::linear(vec![
            ResourceLimitLayer::new("loop")
                .with_parent("loop")
                .with_limit("item", 1, 2),
        ]);
        let error = chain.expand().unwrap_err();
        assert!(
            matches!(error, ResourceLimitError::Cycle { cycle } if cycle == vec!["loop", "loop"])
        );
    }

    #[test]
    fn parent_chain_is_ordered_root_to_leaf_and_table_is_complete() {
        let chain = ResourceLimitChain {
            target: Some("container".to_owned()),
            layers: vec![
                ResourceLimitLayer::new("container")
                    .with_parent("platform")
                    .with_limit("RLIMIT_NOFILE", 256, 512),
                ResourceLimitLayer::new("platform")
                    .with_parent("host")
                    .with_limit("RLIMIT_NOFILE", 1024, 2048),
                ResourceLimitLayer::new("host").with_limit("RLIMIT_NOFILE", 4096, 8192),
            ],
        };

        let expansion = chain.expand().unwrap();
        assert_eq!(
            expansion
                .rows
                .iter()
                .map(|row| row.layer.clone())
                .collect::<Vec<_>>(),
            vec!["host", "platform", "container"]
        );
        assert_eq!(
            expansion.effective_pair("RLIMIT_NOFILE"),
            Some(LimitPair::new(256, 512))
        );

        let table = expansion.render_table();
        assert!(table.contains("layer"));
        assert!(table.contains("limit_item"));
        assert!(table.contains("effective_soft"));
        assert!(table.contains("host"));
        assert!(table.contains("container"));
    }

    #[test]
    fn thousand_layer_chain_expands_within_100_milliseconds() {
        let layers = (0..1000)
            .map(|index| {
                let ceiling = 10_000_u64 - index;
                ResourceLimitLayer::new(format!("layer-{index:04}")).with_limit(
                    "RLIMIT_NOFILE",
                    ceiling,
                    ceiling + 10,
                )
            })
            .collect();
        let chain = ResourceLimitChain::linear(layers);

        let started = Instant::now();
        let expansion = chain.expand().unwrap();
        let elapsed = started.elapsed();

        assert_eq!(expansion.rows.len(), 1000);
        assert_eq!(
            expansion.effective_pair("RLIMIT_NOFILE"),
            Some(LimitPair::new(9001, 9011))
        );
        assert!(
            elapsed < std::time::Duration::from_millis(100),
            "1000-layer expansion took {elapsed:?}, exceeding the 100 ms budget"
        );
        eprintln!(
            "1000-layer single-item expansion: {elapsed:?} ({} rows)",
            expansion.rows.len()
        );
    }

    #[test]
    fn thousand_layer_chain_with_many_items_stays_within_budget() {
        const ITEMS: usize = 16;
        let item_names: Vec<String> = (0..ITEMS).map(|index| format!("item-{index:02}")).collect();
        let layers = (0..1000)
            .map(|layer_index| {
                let mut layer = ResourceLimitLayer::new(format!("layer-{layer_index:04}"));
                for (item_index, item) in item_names.iter().enumerate() {
                    let ceiling = 100_000_u64 - (layer_index as u64) * 3 - (item_index as u64);
                    layer = layer.with_limit(item.clone(), ceiling, ceiling + 7);
                }
                layer
            })
            .collect();
        let chain = ResourceLimitChain::linear(layers);

        let started = Instant::now();
        let expansion = chain.expand().unwrap();
        let elapsed = started.elapsed();

        assert_eq!(expansion.layer_count, 1000);
        assert_eq!(expansion.item_count, ITEMS);
        assert_eq!(expansion.rows.len(), 1000 * ITEMS);
        for (item_index, item) in item_names.iter().enumerate() {
            let expected_soft = 100_000_u64 - 999 * 3 - item_index as u64;
            assert_eq!(
                expansion.effective_pair(item),
                Some(LimitPair::new(expected_soft, expected_soft + 7))
            );
        }
        assert!(
            elapsed < std::time::Duration::from_millis(100),
            "1000-layer x {ITEMS}-item expansion took {elapsed:?}, exceeding 100 ms"
        );
        eprintln!(
            "1000-layer x {ITEMS}-item expansion: {elapsed:?} ({} rows)",
            expansion.rows.len()
        );
    }

    #[test]
    fn json_report_round_trips_and_writes_table_file() {
        let chain = ResourceLimitChain::linear(vec![
            ResourceLimitLayer::new("root").with_limit("RLIMIT_NOFILE", 1024, 2048),
            ResourceLimitLayer::new("child").with_limit("RLIMIT_NOFILE", 512, 1024),
        ]);
        let expansion = chain.expand().unwrap();
        let json = expansion.to_json().unwrap();
        let parsed: ResourceLimitExpansion = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, expansion);

        let directory = tempdir().unwrap();
        let report_path = directory.path().join("nested").join("resource-limits.json");
        expansion.write_json(&report_path).unwrap();
        let written = std::fs::read_to_string(&report_path).unwrap();
        assert!(written.contains("\"layer\": \"child\""));
        assert!(written.contains("\"effective_hard\": 1024"));
    }

    #[test]
    fn prepare_oci_spec_appends_existing_rlimits_and_replaces_them_with_effective() {
        let chain_dir = tempdir().unwrap();
        let chain_path = chain_dir.path().join("chain.json");
        std::fs::write(
            &chain_path,
            serde_json::to_string(&ResourceLimitChain::linear(vec![
                ResourceLimitLayer::new("parent").with_limit("RLIMIT_NOFILE", 2048, 4096),
            ]))
            .unwrap(),
        )
        .unwrap();

        let original = PosixRlimitBuilder::default()
            .typ(PosixRlimitType::RlimitNofile)
            .soft(1024_u64)
            .hard(2048_u64)
            .build()
            .unwrap();
        let mut spec = SpecBuilder::default()
            .process(
                ProcessBuilder::default()
                    .rlimits(vec![original])
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();

        let expansion = prepare_oci_spec(&mut spec, Some(&chain_path)).unwrap();
        assert_eq!(expansion.rows.last().unwrap().layer, OCI_RLIMIT_LAYER_ID);

        let process = spec.process().as_ref().unwrap();
        let rlimits = process.rlimits().as_ref().unwrap();
        assert_eq!(rlimits.len(), 1);
        assert_eq!(rlimits[0].soft(), 1024);
        assert_eq!(rlimits[0].hard(), 2048);
    }

    #[test]
    fn prepare_oci_spec_rejects_oci_child_relaxing_parent_chain() {
        let chain_dir = tempdir().unwrap();
        let chain_path = chain_dir.path().join("chain.json");
        std::fs::write(
            &chain_path,
            serde_json::to_string(&ResourceLimitChain::linear(vec![
                ResourceLimitLayer::new("parent").with_limit("RLIMIT_NOFILE", 512, 1024),
            ]))
            .unwrap(),
        )
        .unwrap();

        let rlimit = PosixRlimitBuilder::default()
            .typ(PosixRlimitType::RlimitNofile)
            .soft(1024_u64)
            .hard(2048_u64)
            .build()
            .unwrap();
        let mut spec = SpecBuilder::default()
            .process(
                ProcessBuilder::default()
                    .rlimits(vec![rlimit])
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();

        let error = prepare_oci_spec(&mut spec, Some(&chain_path)).unwrap_err();
        match error {
            ResourceLimitError::Relaxation {
                layer,
                field,
                inherited,
                requested,
                ..
            } => {
                assert_eq!(layer, OCI_RLIMIT_LAYER_ID);
                assert_eq!(field, "soft");
                assert_eq!(inherited, 512);
                assert_eq!(requested, 1024);
            }
            other => panic!("expected relaxation error, got {other:?}"),
        }
    }

    #[test]
    fn annotation_chain_is_supported_without_cli_path() {
        let chain =
            ResourceLimitChain::linear(vec![ResourceLimitLayer::new("annotated-root").with_limit(
                "RLIMIT_CPU",
                60,
                120,
            )]);
        let mut annotations = HashMap::new();
        annotations.insert(
            HIERARCHY_ANNOTATION.to_owned(),
            serde_json::to_string(&chain).unwrap(),
        );

        let rlimit = PosixRlimitBuilder::default()
            .typ(PosixRlimitType::RlimitCpu)
            .soft(30_u64)
            .hard(60_u64)
            .build()
            .unwrap();
        let mut spec = SpecBuilder::default()
            .annotations(annotations)
            .process(
                ProcessBuilder::default()
                    .rlimits(vec![rlimit])
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();

        let expansion = prepare_oci_spec(&mut spec, None).unwrap();
        assert_eq!(
            expansion.effective_pair("RLIMIT_CPU"),
            Some(LimitPair::new(30, 60))
        );
        let process = spec.process().as_ref().unwrap();
        assert!(process.rlimits().is_some());
    }

    #[test]
    fn missing_item_in_child_inherits_every_effective_field() {
        let chain = ResourceLimitChain::linear(vec![
            ResourceLimitLayer::new("root").with_limit("RLIMIT_NOFILE", 1000, 2000),
            ResourceLimitLayer::new("middle").with_declaration(
                "RLIMIT_NOFILE",
                LimitDeclaration {
                    soft: Some(800),
                    hard: None,
                },
            ),
            ResourceLimitLayer::new("leaf"),
        ]);

        let expansion = chain.expand().unwrap();
        assert_eq!(
            expansion.effective_pair("RLIMIT_NOFILE"),
            Some(LimitPair::new(800, 2000))
        );
        let middle_row = &expansion.rows[1];
        assert_eq!(middle_row.declared_soft, Some(800));
        assert_eq!(middle_row.declared_hard, None);
        assert_eq!(middle_row.effective_hard, 2000);
        assert!(middle_row.tightened);

        let leaf_row = &expansion.rows[2];
        assert_eq!(leaf_row.declared_soft, None);
        assert_eq!(leaf_row.declared_hard, None);
        assert_eq!(
            (leaf_row.effective_soft, leaf_row.effective_hard),
            (800, 2000)
        );
        assert!(!leaf_row.tightened);
    }

    #[test]
    fn scalar_cap_helper_produces_equal_pair_and_strictest_wins() {
        let chain = ResourceLimitChain::linear(vec![
            ResourceLimitLayer::new("root").with_cap("pids.max", 4096),
            ResourceLimitLayer::new("child").with_cap("pids.max", 128),
        ]);

        let expansion = chain.expand().unwrap();
        assert_eq!(
            expansion.effective_pair("pids.max"),
            Some(LimitPair::new(128, 128))
        );
        assert_eq!(expansion.rows.len(), 2);
        assert!(expansion.rows[1].tightened);
    }

    #[test]
    fn chain_parse_accepts_bare_layer_array() {
        let text = r#"[
            {"id": "root", "limits": {"RLIMIT_NOFILE": {"soft": 1024, "hard": 2048}}},
            {"id": "child", "parent": "root", "limits": {"RLIMIT_NOFILE": {"soft": 512}}}
        ]"#;
        let chain = ResourceLimitChain::parse(text).unwrap();
        assert_eq!(chain.layers.len(), 2);
        let expansion = chain.expand().unwrap();
        assert_eq!(
            expansion.effective_pair("RLIMIT_NOFILE"),
            Some(LimitPair::new(512, 2048))
        );
    }

    #[test]
    fn duplicate_layer_ids_are_rejected() {
        let chain = ResourceLimitChain {
            target: Some("a".to_owned()),
            layers: vec![
                ResourceLimitLayer::new("a").with_parent("b"),
                ResourceLimitLayer::new("b"),
                ResourceLimitLayer::new("a"),
            ],
        };
        let error = chain.expand().unwrap_err();
        assert!(matches!(error, ResourceLimitError::DuplicateLayer(id) if id == "a"));
    }

    #[test]
    fn missing_parent_is_reported() {
        let chain = ResourceLimitChain {
            target: Some("leaf".to_owned()),
            layers: vec![ResourceLimitLayer::new("leaf").with_parent("ghost")],
        };
        let error = chain.expand().unwrap_err();
        assert!(matches!(
            error,
            ResourceLimitError::MissingParent { layer, parent }
                if layer == "leaf" && parent == "ghost"
        ));
    }

    #[test]
    fn prepare_oci_spec_without_chain_or_rlimits_leaves_spec_untouched() {
        let mut process = ProcessBuilder::default().build().unwrap();
        // oci-spec's Process builder installs a convenience NOFILE default;
        // a config.json without rlimits deserializes to `None` instead.
        process.set_rlimits(None);
        let mut spec = SpecBuilder::default().process(process).build().unwrap();
        assert!(spec.process().as_ref().unwrap().rlimits().is_none());

        let expansion = prepare_oci_spec(&mut spec, None).unwrap();
        assert_eq!(expansion.layer_count, 0);
        assert_eq!(expansion.rows.len(), 0);
        assert!(spec.process().as_ref().unwrap().rlimits().is_none());
    }

    #[test]
    fn prepare_oci_spec_ignores_generic_items_without_rlimit_names() {
        let chain_dir = tempdir().unwrap();
        let chain_path = chain_dir.path().join("chain.json");
        std::fs::write(
            &chain_path,
            serde_json::to_string(&ResourceLimitChain::linear(vec![
                ResourceLimitLayer::new("root").with_cap("memory.max", 1_073_741_824),
            ]))
            .unwrap(),
        )
        .unwrap();

        let mut spec = SpecBuilder::default()
            .process(ProcessBuilder::default().build().unwrap())
            .build()
            .unwrap();
        if let Some(process) = spec.process_mut() {
            process.set_rlimits(None);
        }

        let expansion = prepare_oci_spec(&mut spec, Some(&chain_path)).unwrap();
        assert_eq!(
            expansion.effective_pair("memory.max"),
            Some(LimitPair::new(1_073_741_824, 1_073_741_824))
        );
        assert!(spec.process().as_ref().unwrap().rlimits().is_none());
    }

    #[test]
    fn relaxation_error_carries_layer_item_and_values() {
        let chain = ResourceLimitChain::linear(vec![
            ResourceLimitLayer::new("host").with_limit("RLIMIT_NOFILE", 64, 128),
            ResourceLimitLayer::new("container").with_limit("RLIMIT_NOFILE", 128, 256),
        ]);
        let error = chain.expand().unwrap_err();
        let message = error.to_string();
        assert!(message.contains("container"));
        assert!(message.contains("RLIMIT_NOFILE"));
        assert!(message.contains("inherited 64"));
        assert!(message.contains("requested 128"));
    }
}
