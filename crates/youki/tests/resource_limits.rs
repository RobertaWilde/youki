//! End-to-end coverage for the `youki resource-limits` subcommand.
//!
//! These tests only exercise the standalone expansion/validation command, so
//! they need neither root privileges nor cgroup access.

use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::tempdir;

fn run_youki(root: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_youki"))
        .arg("--root")
        .arg(root)
        .args(args)
        .output()
        .expect("failed to spawn youki")
}

fn write_chain(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    path
}

const HIERARCHY: &str = r#"{
  "target": "container",
  "layers": [
    {"id": "container", "parent": "platform",
     "limits": {"RLIMIT_NOFILE": {"soft": 1024, "hard": 2048}}},
    {"id": "platform", "parent": "host",
     "limits": {"RLIMIT_NOFILE": {"soft": 2048, "hard": 4096}}},
    {"id": "host",
     "limits": {"RLIMIT_NOFILE": {"soft": 8192, "hard": 16384}}}
  ]
}"#;

#[test]
fn resource_limits_command_prints_table_and_writes_report() {
    let dir = tempdir().unwrap();
    let chain = write_chain(dir.path(), "chain.json", HIERARCHY);
    let report = dir.path().join("report.json");

    let output = run_youki(
        &dir.path().join("root"),
        &[
            "resource-limits",
            "--chain",
            chain.to_str().unwrap(),
            "--format",
            "json",
            "--output",
            report.to_str().unwrap(),
        ],
    );

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"layer_count\": 3"), "stdout: {stdout}");
    assert!(
        stdout.contains("\"effective_soft\": 1024"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("\"effective_hard\": 2048"),
        "stdout: {stdout}"
    );

    let report_content = fs::read_to_string(&report).unwrap();
    assert!(report_content.contains("RLIMIT_NOFILE"));
    assert!(report_content.contains("\"layer\": \"host\""));
    assert!(report_content.contains("\"layer\": \"container\""));
}

#[test]
fn resource_limits_command_rejects_child_relaxation() {
    let dir = tempdir().unwrap();
    let chain = write_chain(
        dir.path(),
        "relax.json",
        r#"[
            {"id": "root", "limits": {"RLIMIT_NOFILE": {"soft": 512, "hard": 1024}}},
            {"id": "child", "limits": {"RLIMIT_NOFILE": {"soft": 2048, "hard": 4096}}}
        ]"#,
    );

    let output = run_youki(
        &dir.path().join("root"),
        &["resource-limits", "--chain", chain.to_str().unwrap()],
    );

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("relaxes the inherited ceiling"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("inherited 512"), "stderr: {stderr}");
    assert!(stderr.contains("requested 2048"), "stderr: {stderr}");
}

#[test]
fn resource_limits_command_rejects_cycle() {
    let dir = tempdir().unwrap();
    let chain = write_chain(
        dir.path(),
        "cycle.json",
        r#"{
            "target": "a",
            "layers": [
                {"id": "a", "parent": "b", "limits": {"item": {"soft": 1, "hard": 2}}},
                {"id": "b", "parent": "a", "limits": {"item": {"soft": 1, "hard": 2}}}
            ]
        }"#,
    );

    let output = run_youki(
        &dir.path().join("root"),
        &["resource-limits", "--chain", chain.to_str().unwrap()],
    );

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cycle: a -> b -> a"), "stderr: {stderr}");
}

#[test]
fn resource_limits_command_requires_input() {
    let dir = tempdir().unwrap();
    let output = run_youki(&dir.path().join("root"), &["resource-limits"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("either --chain") || stderr.contains("required arguments"),
        "stderr: {stderr}"
    );
}
