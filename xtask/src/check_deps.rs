use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{bail, Context, Result};
use serde_json::Value;

const TEST_UTIL_CRATES: &[&str] = &[
    "custom-ring-test-validator",
    "litesvm",
    "spr-program-test",
    "spr-test-utils",
    "zk-ring-program",
];
const CORE_SDK_CRATES: &[&str] = &["zolana-ring-keys", "zolana-ring-transaction"];
const CORE_SDK_FORBIDDEN: &[&str] = &[
    "spr-client",
    "spr-program",
    "zolana-operator-custody",
    "zolana-ring-client",
    "zolana-ring-indexer",
    "zolana-secret-file",
];
const INDEXER_SDK_FORBIDDEN: &[&str] = &[
    "spr-client",
    "zolana-operator-custody",
    "zolana-ring-client",
];
const CLI_COMMON_FORBIDDEN: &[&str] = &["custom-ring-cli", "zolana-ring-client"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layer {
    Program,
    ProgramLib,
    SdkLib,
    Service,
    Cli,
    ProgramTest,
    Tool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DepScope {
    Workspace(Layer),
    ZolanaSdk,
    ZolanaService,
    ZolanaTest,
    External,
}

struct Dependency {
    name: String,
    dev: bool,
    scope: DepScope,
}

struct Package {
    name: String,
    layer: Layer,
    dependencies: Vec<Dependency>,
}

pub(crate) fn run_workspace() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("xtask has no workspace root")?;
    run(root)
}

fn run(root: &Path) -> Result<()> {
    let found = violations(&packages(root)?);
    if found.is_empty() {
        println!("check-deps ok");
        return Ok(());
    }
    for violation in &found {
        eprintln!("check-deps violation {violation}");
    }
    bail!("{} dependency rule violations", found.len())
}

fn packages(root: &Path) -> Result<Vec<Package>> {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(root)
        .output()
        .context("running cargo metadata")?;
    if !output.status.success() {
        bail!(
            "cargo metadata failed with {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let metadata: Value = serde_json::from_slice(&output.stdout).context("cargo metadata json")?;
    let roots = candidate_roots(root);
    metadata
        .get("packages")
        .and_then(Value::as_array)
        .context("cargo metadata has no packages")?
        .iter()
        .map(|package| parse_package(package, &roots))
        .collect()
}

fn candidate_roots(root: &Path) -> Vec<PathBuf> {
    let mut roots = vec![root.to_path_buf()];
    if let Ok(canonical) = fs::canonicalize(root) {
        if canonical != root {
            roots.push(canonical);
        }
    }
    roots
}

fn parse_package(package: &Value, roots: &[PathBuf]) -> Result<Package> {
    let field = |key: &str| {
        package
            .get(key)
            .and_then(Value::as_str)
            .with_context(|| format!("package missing {key}"))
    };
    let name = field("name")?.to_owned();
    let manifest = field("manifest_path")?;
    let layer = classify_manifest(Path::new(manifest), roots)
        .with_context(|| format!("unclassified workspace package {name} at {manifest}"))?;
    let dependencies = package
        .get("dependencies")
        .and_then(Value::as_array)
        .with_context(|| format!("package {name} has no dependencies"))?
        .iter()
        .map(|dependency| parse_dependency(dependency, roots))
        .collect::<Result<_>>()?;
    Ok(Package {
        name,
        layer,
        dependencies,
    })
}

fn parse_dependency(dependency: &Value, roots: &[PathBuf]) -> Result<Dependency> {
    let name = dependency
        .get("name")
        .and_then(Value::as_str)
        .context("dependency without a name")?
        .to_owned();
    let dev = dependency.get("kind").and_then(Value::as_str) == Some("dev");
    let scope = dependency
        .get("path")
        .and_then(Value::as_str)
        .map_or(DepScope::External, |path| {
            classify_dep_path(Path::new(path), roots)
        });
    Ok(Dependency { name, dev, scope })
}

fn relative_to_roots<'a>(path: &'a Path, roots: &[PathBuf]) -> Option<&'a Path> {
    roots.iter().find_map(|root| path.strip_prefix(root).ok())
}

fn classify_workspace_layer(relative: &Path) -> Option<Layer> {
    let first = relative.components().next()?.as_os_str().to_str()?;
    match first {
        "programs" | "examples" => Some(Layer::Program),
        "program-libs" => Some(Layer::ProgramLib),
        "sdk-libs" => Some(Layer::SdkLib),
        "services" => Some(Layer::Service),
        "cli" => Some(Layer::Cli),
        "program-tests" => Some(Layer::ProgramTest),
        "xtask" => Some(Layer::Tool),
        _ => None,
    }
}

fn classify_manifest(manifest: &Path, roots: &[PathBuf]) -> Option<Layer> {
    classify_workspace_layer(relative_to_roots(manifest, roots)?)
}

fn classify_dep_path(path: &Path, roots: &[PathBuf]) -> DepScope {
    let Some(relative) = relative_to_roots(path, roots) else {
        return DepScope::External;
    };
    if let Some(layer) = classify_workspace_layer(relative) {
        return DepScope::Workspace(layer);
    }
    let mut parts = relative.components();
    let first = parts.next().and_then(|part| part.as_os_str().to_str());
    let second = parts.next().and_then(|part| part.as_os_str().to_str());
    match (first, second) {
        (Some("zolana"), Some("sdk-libs")) => DepScope::ZolanaSdk,
        (Some("zolana"), Some("services")) => DepScope::ZolanaService,
        (Some("zolana"), Some("program-tests")) => DepScope::ZolanaTest,
        _ => DepScope::External,
    }
}

fn violations(packages: &[Package]) -> Vec<String> {
    let mut found = Vec::new();
    for package in packages {
        for dependency in package
            .dependencies
            .iter()
            .filter(|dependency| !dependency.dev)
        {
            if let Some(reason) = check_edge(package, dependency) {
                found.push(format!(
                    "{} depends on {}, {reason}",
                    package.name, dependency.name
                ));
            }
        }
    }
    found
}

fn check_edge(package: &Package, dependency: &Dependency) -> Option<&'static str> {
    let dep_name = dependency.name.as_str();
    let pkg_name = package.name.as_str();
    if matches!(
        package.layer,
        Layer::Program | Layer::ProgramLib | Layer::SdkLib | Layer::Service | Layer::Cli
    ) && (TEST_UTIL_CRATES.contains(&dep_name)
        || matches!(
            dependency.scope,
            DepScope::ZolanaTest | DepScope::Workspace(Layer::ProgramTest)
        ))
    {
        return Some("production crates never depend on test crates");
    }
    match package.layer {
        Layer::Program => match dependency.scope {
            DepScope::Workspace(Layer::SdkLib | Layer::Service | Layer::Cli | Layer::Tool)
            | DepScope::ZolanaSdk
            | DepScope::ZolanaService => {
                Some("programs never depend on SDK, service, or CLI crates")
            }
            _ => None,
        },
        Layer::ProgramLib => match dependency.scope {
            DepScope::Workspace(
                Layer::Program | Layer::SdkLib | Layer::Service | Layer::Cli | Layer::Tool,
            )
            | DepScope::ZolanaSdk
            | DepScope::ZolanaService => {
                Some("program libs never depend on programs, SDKs, services, or CLI")
            }
            _ => None,
        },
        Layer::SdkLib => {
            if matches!(
                dependency.scope,
                DepScope::Workspace(Layer::Program | Layer::Service | Layer::Cli | Layer::Tool)
                    | DepScope::ZolanaService
            ) {
                return Some("SDK libs never depend on programs, services, or CLI");
            }
            if CORE_SDK_CRATES.contains(&pkg_name) && CORE_SDK_FORBIDDEN.contains(&dep_name) {
                return Some("core SDK crates never depend on client or runtime SDK crates");
            }
            if pkg_name == "zolana-ring-indexer" && INDEXER_SDK_FORBIDDEN.contains(&dep_name) {
                return Some("indexer SDK never depends on client or custody crates");
            }
            if pkg_name == "zolana-secret-file"
                && matches!(dependency.scope, DepScope::Workspace(_))
            {
                return Some("secret file crate stays free of workspace crates");
            }
            None
        }
        Layer::Service => {
            if matches!(
                dependency.scope,
                DepScope::Workspace(Layer::Program | Layer::Cli | Layer::Tool)
            ) {
                return Some("services never depend on programs or CLI");
            }
            if matches!(dependency.scope, DepScope::Workspace(Layer::Service)) {
                return check_service_dag(pkg_name, dep_name);
            }
            None
        }
        Layer::Cli => {
            if matches!(
                dependency.scope,
                DepScope::Workspace(Layer::Program | Layer::Service | Layer::Tool)
                    | DepScope::ZolanaService
            ) {
                return Some("CLI never depends on programs or services");
            }
            if pkg_name == "zolana-cli-common" && CLI_COMMON_FORBIDDEN.contains(&dep_name) {
                return Some("CLI common never depends on CLI or ring client");
            }
            None
        }
        Layer::ProgramTest | Layer::Tool => None,
    }
}

fn check_service_dag(pkg_name: &str, dep_name: &str) -> Option<&'static str> {
    if pkg_name == dep_name {
        return None;
    }
    if pkg_name == "ring-indexer" {
        return (dep_name != "ring-service-core")
            .then_some("ring indexer depends only on ring service core");
    }
    let Some(pkg_rank) = service_rank(pkg_name) else {
        return Some("unranked service crate cannot depend on service crates");
    };
    let Some(dep_rank) = service_rank(dep_name) else {
        return Some("service cannot depend on an unranked service crate");
    };
    (dep_rank >= pkg_rank).then_some("service dependencies follow strict layer order")
}

fn service_rank(name: &str) -> Option<u8> {
    match name {
        "ring-service-core" => Some(0),
        "ring-writer" => Some(1),
        "ring-audit" => Some(2),
        "ring-cosigner" => Some(3),
        "ring-relay" => Some(4),
        "zolana-ring-rpc" => Some(5),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(name: &str, layer: Layer, dep_name: &str, scope: DepScope, dev: bool) -> Package {
        Package {
            name: name.into(),
            layer,
            dependencies: vec![Dependency {
                name: dep_name.into(),
                dev,
                scope,
            }],
        }
    }

    #[test]
    fn programs_and_program_libs_reject_sdk_service_cli_and_test_deps() {
        for (pkg, layer, dep, scope) in [
            (
                "custom-ring-program",
                Layer::Program,
                "zolana-ring-client",
                DepScope::Workspace(Layer::SdkLib),
            ),
            (
                "custom-ring-program",
                Layer::Program,
                "spr-client",
                DepScope::ZolanaSdk,
            ),
            (
                "custom-ring-interface",
                Layer::ProgramLib,
                "zolana-ring-keys",
                DepScope::Workspace(Layer::SdkLib),
            ),
            (
                "zolana-ring-policy",
                Layer::ProgramLib,
                "ring-service-core",
                DepScope::Workspace(Layer::Service),
            ),
            (
                "custom-ring-interface",
                Layer::ProgramLib,
                "custom-ring-program",
                DepScope::Workspace(Layer::Program),
            ),
        ] {
            let found = violations(&[package(pkg, layer, dep, scope, false)]);
            assert_eq!(found.len(), 1, "{pkg} -> {dep}");
            assert!(violations(&[package(pkg, layer, dep, scope, true)]).is_empty());
        }
    }

    #[test]
    fn sdk_crates_enforce_service_cli_test_and_core_boundaries() {
        for (pkg, dep, scope) in [
            (
                "zolana-ring-client",
                "ring-service-core",
                DepScope::Workspace(Layer::Service),
            ),
            (
                "zolana-ring-client",
                "custom-ring-cli",
                DepScope::Workspace(Layer::Cli),
            ),
            ("zolana-ring-client", "spr-test-utils", DepScope::ZolanaTest),
            (
                "zolana-ring-keys",
                "zolana-ring-client",
                DepScope::Workspace(Layer::SdkLib),
            ),
            (
                "zolana-ring-transaction",
                "zolana-ring-client",
                DepScope::Workspace(Layer::SdkLib),
            ),
            ("zolana-ring-transaction", "litesvm", DepScope::External),
            (
                "zolana-secret-file",
                "zolana-ring-policy",
                DepScope::Workspace(Layer::ProgramLib),
            ),
        ] {
            assert_eq!(
                violations(&[package(pkg, Layer::SdkLib, dep, scope, false)]).len(),
                1,
                "{pkg} -> {dep}"
            );
        }
        assert!(violations(&[package(
            "zolana-ring-transaction",
            Layer::SdkLib,
            "zolana-ring-keys",
            DepScope::Workspace(Layer::SdkLib),
            false,
        )])
        .is_empty());
    }

    #[test]
    fn service_and_cli_layer_rules_block_inversions() {
        assert_eq!(
            violations(&[package(
                "ring-service-core",
                Layer::Service,
                "ring-writer",
                DepScope::Workspace(Layer::Service),
                false,
            )])
            .len(),
            1
        );
        assert_eq!(
            violations(&[package(
                "ring-writer",
                Layer::Service,
                "ring-audit",
                DepScope::Workspace(Layer::Service),
                false,
            )])
            .len(),
            1
        );
        assert!(violations(&[package(
            "ring-audit",
            Layer::Service,
            "ring-writer",
            DepScope::Workspace(Layer::Service),
            false,
        )])
        .is_empty());
        assert_eq!(
            violations(&[package(
                "custom-ring-cli",
                Layer::Cli,
                "ring-service-core",
                DepScope::Workspace(Layer::Service),
                false,
            )])
            .len(),
            1
        );
        assert_eq!(
            violations(&[package(
                "zolana-cli-common",
                Layer::Cli,
                "zolana-ring-client",
                DepScope::Workspace(Layer::SdkLib),
                false,
            )])
            .len(),
            1
        );
    }

    #[test]
    fn unranked_service_crate_rejects_service_dependencies() {
        assert!(violations(&[package(
            "ring-indexer",
            Layer::Service,
            "ring-service-core",
            DepScope::Workspace(Layer::Service),
            false,
        )])
        .is_empty());
        assert_eq!(
            violations(&[package(
                "ring-indexer",
                Layer::Service,
                "ring-writer",
                DepScope::Workspace(Layer::Service),
                false,
            )])
            .len(),
            1
        );
        assert_eq!(
            violations(&[package(
                "ring-unranked",
                Layer::Service,
                "ring-service-core",
                DepScope::Workspace(Layer::Service),
                false,
            )])
            .len(),
            1
        );
        assert_eq!(
            violations(&[package(
                "ring-writer",
                Layer::Service,
                "ring-unranked",
                DepScope::Workspace(Layer::Service),
                false,
            )])
            .len(),
            1
        );
    }

    #[test]
    fn path_classification_separates_workspace_from_zolana_submodule() {
        let roots = vec![PathBuf::from("/repo")];
        assert_eq!(
            classify_dep_path(Path::new("/repo/sdk-libs/client"), &roots),
            DepScope::Workspace(Layer::SdkLib)
        );
        assert_eq!(
            classify_dep_path(Path::new("/repo/zolana/sdk-libs/client"), &roots),
            DepScope::ZolanaSdk
        );
        assert_eq!(
            classify_dep_path(Path::new("/repo/zolana/program-libs/interface"), &roots),
            DepScope::External
        );
        assert_eq!(
            classify_dep_path(Path::new("/repo/zolana/program-tests/test-utils"), &roots),
            DepScope::ZolanaTest
        );
    }
}
