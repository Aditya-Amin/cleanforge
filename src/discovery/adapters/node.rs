//! Node.js artifact adapter.
//!
//! Covers dependency trees, build output and package-manager caches.
//!
//! * `node_modules` is always `review`: removing it breaks a project until
//!   dependencies are reinstalled, and it can contain patched packages.
//! * Build output is only reported when the surrounding project provides
//!   context (a `package.json`, `tsconfig.json`, or a Next.js configuration).
//! * Package-manager caches require structural markers.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::core::candidate::{
    Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
    CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
};
use crate::core::scan::DirectorySummary;
use crate::discovery::DiscoveryWarningKind;
use crate::discovery::adapters::{
    AdapterOutcome, finalize, mark_protected, origin_evidence, protected_entries, size_evidence,
};
use crate::discovery::env::LocatedPath;
use crate::discovery::verify;

/// Package-manager lockfiles that indicate a Node.js project.
const LOCKFILES: &[&str] = &["package-lock.json", "yarn.lock", "pnpm-lock.yaml"];

/// Whether a directory looks like a Node.js project root.
#[must_use]
pub fn is_project_root(dir: &Path) -> bool {
    verify::real_file_exists(dir, "package.json")
        || LOCKFILES
            .iter()
            .any(|lockfile| verify::real_file_exists(dir, lockfile))
}

/// Build a `node_modules` candidate.
#[must_use]
pub fn node_modules_candidate(summary: &DirectorySummary) -> Option<Candidate> {
    if summary.apparent_bytes == 0 {
        return None;
    }

    let parent = summary.path.parent();
    let project_context = parent.is_some_and(is_project_root);
    let inner_manifest = verify::real_file_exists(&summary.path, "package.json")
        || verify::real_file_exists(&summary.path, ".package-lock.json");

    let (confidence, mut evidence) = if project_context {
        (
            CandidateConfidence::High,
            vec![
                Evidence::new(EvidenceKind::Name, "directory named node_modules"),
                Evidence::new(
                    EvidenceKind::ProjectContext,
                    "parent directory contains a Node.js manifest or lockfile",
                ),
            ],
        )
    } else if inner_manifest {
        (
            CandidateConfidence::Medium,
            vec![
                Evidence::new(EvidenceKind::Name, "directory named node_modules"),
                Evidence::new(
                    EvidenceKind::Structure,
                    "contains a package manifest but the parent project is not identifiable",
                ),
            ],
        )
    } else {
        (
            CandidateConfidence::Low,
            vec![
                Evidence::new(EvidenceKind::Name, "directory named node_modules"),
                Evidence::new(
                    EvidenceKind::Structure,
                    "no manifest or lockfile found in the directory or its parent",
                ),
            ],
        )
    };
    evidence.push(size_evidence(summary));

    let mut risk = CandidateRisk::Review;
    let mut eligibility = CleanupEligibility::ReviewRequired;
    mark_protected(
        &mut evidence,
        &mut risk,
        &mut eligibility,
        &protected_entries(&summary.path),
    );

    finalize(CandidateDraft {
        path: summary.path.clone(),
        category: CandidateCategory::NodeModules,
        source: CandidateSource::NodeArtifacts,
        apparent_size: summary.apparent_bytes,
        allocated_size: summary.allocated_bytes,
        file_count: Some(summary.files),
        directory_count: Some(summary.directories),
        description: "Installed Node.js dependencies; required by the project until reinstalled"
            .to_owned(),
        evidence,
        risk,
        confidence,
        eligibility,
    })
    .ok()
}

/// Artifact directory names handled by this adapter.
const ARTIFACT_NAMES: &[&str] = &["dist", "build", "out", ".next"];
/// How many ancestors above the artifact are searched for a project manifest.
const MAX_PROJECT_UP: usize = 2;
/// Bounded deep sample for protected content and special-file evidence.
const MAX_DEEP_ENTRIES: usize = 1024;
/// Maximum depth walked by the deep sample.
const MAX_DEEP_DEPTH: usize = 4;
/// Maximum JSON nesting inspected in package.json fields.
const MAX_JSON_DEPTH: usize = 6;

/// Framework configuration files that count as project context.
const FRAMEWORK_CONFIG_FILES: &[&str] = &[
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "next.config.cjs",
    "vite.config.js",
    "vite.config.mjs",
    "vite.config.ts",
    "vite.config.cjs",
    "webpack.config.js",
    "webpack.config.mjs",
    "webpack.config.ts",
    "webpack.config.cjs",
    "rollup.config.js",
    "rollup.config.mjs",
    "rollup.config.ts",
    "rollup.config.cjs",
    "angular.json",
    "astro.config.mjs",
    "astro.config.js",
    "astro.config.ts",
    "nuxt.config.js",
    "nuxt.config.ts",
    "nuxt.config.mjs",
    "svelte.config.js",
    "gatsby-config.js",
    "gatsby-config.ts",
    "remix.config.js",
    "tsconfig.json",
];

/// Directory names inside an artifact that indicate source, configuration or
/// dependency content rather than generated output.
const NODE_PROTECTED_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    ".github",
    ".config",
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    "keyrings",
    "keychains",
    "config",
    "conf",
    "secrets",
    "credentials",
    "keys",
    "src",
    "public",
    "test",
    "tests",
    "__tests__",
];

/// Exact file names inside an artifact that are configuration, manifests or
/// credentials rather than generated output.
const NODE_PROTECTED_NAMES: &[&str] = &[
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "npm-shrinkwrap.json",
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    ".pnp.cjs",
    ".pnp.js",
    ".babelrc",
    ".eslintrc",
    ".prettierrc",
    ".htaccess",
    "config.json",
    "settings.json",
    "secrets.json",
    "config.xml",
    "settings.xml",
    "appsettings.json",
    "firebase.json",
    "vercel.json",
];

/// Suffixes that indicate source, configuration, documentation or secrets.
const NODE_PROTECTED_SUFFIXES: &[&str] = &[
    ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".py", ".pyc", ".rb", ".go", ".rs", ".java", ".c",
    ".h", ".cpp", ".cs", ".php", ".swift", ".kt", ".scala", ".sh", ".ps1", ".bat", ".sql", ".yml",
    ".yaml", ".toml", ".ini", ".conf", ".cfg", ".md", ".lock", ".crt", ".pem", ".key", ".p12",
    ".pfx",
];

/// Directory names that contribute generated-output structure evidence.
const NODE_MARKER_DIRS: &[&str] = &[
    "assets",
    "static",
    "chunks",
    "server",
    "cache",
    ".cache",
    "standalone",
    "types",
    "images",
    "img",
    "fonts",
    "media",
    "css",
    "js",
    "locales",
    "_next",
    ".vite",
];

/// Exact file names that are generated output rather than user content.
const NODE_KNOWN_FILES: &[&str] = &[
    "index.html",
    "index.htm",
    "200.html",
    "404.html",
    "500.html",
    "favicon.ico",
    "robots.txt",
    "humans.txt",
    "security.txt",
    "sitemap.xml",
    "sitemap.txt",
    "rss.xml",
    "atom.xml",
    "feed.xml",
    "manifest.json",
    "manifest.webmanifest",
    "asset-manifest.json",
    "service-worker.js",
    "sw.js",
    "registersw.js",
    "build_id",
    "build-manifest.json",
    "app-build-manifest.json",
    "app-path-routes-manifest.json",
    "prerender-manifest.json",
    "routes-manifest.json",
    "react-loadable-manifest.json",
    "required-server-files.json",
    "export-marker.json",
    "images-manifest.json",
    "server-reference-manifest.json",
    "server-reference-manifest.js",
    "next-server.js.nft.json",
    "trace",
    "vite.svg",
    "logo.svg",
    "_redirects",
    "_headers",
    "cname",
    ".nojekyll",
    ".gitignore",
    ".npmignore",
    ".ds_store",
];

/// Extensions that are expected inside generated build output.
const NODE_KNOWN_EXTENSIONS: &[&str] = &[
    "js",
    "mjs",
    "cjs",
    "css",
    "map",
    "json",
    "xml",
    "html",
    "htm",
    "ico",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "svg",
    "webp",
    "avif",
    "woff",
    "woff2",
    "ttf",
    "otf",
    "eot",
    "wasm",
    "tsbuildinfo",
];

fn is_artifact_name(name: &str) -> bool {
    ARTIFACT_NAMES
        .iter()
        .any(|artifact| name.eq_ignore_ascii_case(artifact))
}

fn is_node_protected_name(name: &str, artifact: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if verify::is_protected_name(name) {
        return true;
    }
    if lower == ".env" || lower.starts_with(".env.") {
        return true;
    }
    if NODE_PROTECTED_DIRS.contains(&lower.as_str()) {
        return true;
    }
    if lower == ".gitignore" || lower == ".npmignore" || lower == ".ds_store" {
        return false;
    }
    if lower == "package.json" {
        return artifact != ".next";
    }
    if lower == "tsconfig.json" || lower == "jsconfig.json" {
        return artifact != ".next";
    }
    if NODE_PROTECTED_NAMES.contains(&lower.as_str()) {
        return true;
    }
    if lower.starts_with("readme")
        || lower.starts_with("license")
        || lower.starts_with("licence")
        || lower.starts_with("changelog")
    {
        return true;
    }
    if lower.ends_with(".d.ts") {
        return false;
    }
    if lower.starts_with('.') && (lower.ends_with("rc") || lower.contains("config")) {
        return true;
    }
    if lower.contains(".config.") {
        return true;
    }
    NODE_PROTECTED_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

fn is_known_generated_file(name: &str, artifact: &str) -> bool {
    if is_node_protected_name(name, artifact) {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if NODE_KNOWN_FILES.contains(&lower.as_str()) {
        return true;
    }
    if lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts") {
        return true;
    }
    let Some(extension) = Path::new(&lower).extension().and_then(|ext| ext.to_str()) else {
        return false;
    };
    NODE_KNOWN_EXTENSIONS.contains(&extension)
}

/// Evidence markers describing generated build output.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // independent structural markers
struct StructureMarkers {
    index_html: bool,
    next_build: bool,
    next_export: bool,
    manifest: bool,
    assets_dir: bool,
    script_or_style: bool,
    declarations: bool,
}

fn update_markers(markers: &mut StructureMarkers, name: &str, is_dir: bool) {
    let lower = name.to_ascii_lowercase();
    if is_dir {
        if lower == "_next" {
            markers.next_export = true;
        }
        if lower == ".vite" {
            markers.manifest = true;
        }
        if NODE_MARKER_DIRS.contains(&lower.as_str()) {
            markers.assets_dir = true;
        }
        return;
    }

    if lower == "index.html" || lower == "index.htm" {
        markers.index_html = true;
    }
    if matches!(
        lower.as_str(),
        "build_id"
            | "build-manifest.json"
            | "app-build-manifest.json"
            | "app-path-routes-manifest.json"
            | "prerender-manifest.json"
            | "routes-manifest.json"
            | "react-loadable-manifest.json"
            | "required-server-files.json"
            | "export-marker.json"
            | "images-manifest.json"
            | "server-reference-manifest.json"
            | "next-server.js.nft.json"
    ) {
        markers.next_build = true;
    }
    if matches!(
        lower.as_str(),
        "manifest.json" | "manifest.webmanifest" | "asset-manifest.json"
    ) {
        markers.manifest = true;
    }
    if lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts") {
        markers.declarations = true;
    }
    let extension = Path::new(&lower).extension().and_then(|ext| ext.to_str());
    if matches!(extension, Some("js" | "mjs" | "cjs" | "css")) {
        markers.script_or_style = true;
    }
}

fn merge_markers(top: &StructureMarkers, deep: &StructureMarkers) -> StructureMarkers {
    StructureMarkers {
        index_html: top.index_html || deep.index_html,
        next_build: top.next_build || deep.next_build,
        next_export: top.next_export || deep.next_export,
        manifest: top.manifest || deep.manifest,
        assets_dir: top.assets_dir || deep.assets_dir,
        script_or_style: top.script_or_style || deep.script_or_style,
        declarations: top.declarations || deep.declarations,
    }
}

fn marker_summary(markers: &StructureMarkers) -> String {
    let mut parts = Vec::new();
    if markers.index_html {
        parts.push("HTML entry");
    }
    if markers.next_build {
        parts.push("Next.js build metadata");
    }
    if markers.next_export {
        parts.push("Next.js static export");
    }
    if markers.manifest {
        parts.push("generated manifest");
    }
    if markers.assets_dir {
        parts.push("asset directory");
    }
    if markers.script_or_style {
        parts.push("scripts or styles");
    }
    if markers.declarations {
        parts.push("type declarations");
    }
    parts.join(", ")
}

/// Project context resolved from the artifact's immediate parent or a nearby
/// ancestor.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // independent context signals
struct ProjectContext {
    root: Option<PathBuf>,
    manifest_invalid: bool,
    ancestor_only: bool,
    configs: Vec<&'static str>,
    build_script_name: Option<String>,
    framework: Option<&'static str>,
    next_context: bool,
    entrypoint_mentions: bool,
    build_script_mentions: bool,
}

fn project_context(artifact_dir: &Path, artifact: &str) -> ProjectContext {
    let mut context = ProjectContext::default();
    let Some(parent) = artifact_dir.parent() else {
        return context;
    };

    if verify::real_file_exists(parent, "package.json") {
        context.root = Some(parent.to_path_buf());
    } else {
        let mut current = parent;
        for _ in 0..MAX_PROJECT_UP {
            let Some(next) = current.parent() else {
                break;
            };
            current = next;
            if verify::real_file_exists(current, "package.json") {
                context.root = Some(current.to_path_buf());
                context.ancestor_only = true;
                break;
            }
        }
    }

    let Some(root) = context.root.clone() else {
        return context;
    };
    context.configs = FRAMEWORK_CONFIG_FILES
        .iter()
        .copied()
        .filter(|name| verify::real_file_exists(&root, name))
        .collect();

    let Some(text) = verify::read_context_file(&root.join("package.json")) else {
        context.manifest_invalid = true;
        return context;
    };
    let Ok(package) = serde_json::from_str::<Value>(&text) else {
        context.manifest_invalid = true;
        return context;
    };
    if !package.is_object() {
        context.manifest_invalid = true;
        return context;
    }

    let (script_name, script) = detect_build_script(&package);
    context.build_script_name = script_name;
    context.framework = detect_framework(&package, &context.configs, script.as_deref());
    context.next_context = context.framework == Some("Next.js")
        || context
            .configs
            .iter()
            .any(|config| config.starts_with("next.config."));
    context.entrypoint_mentions = entrypoint_mentions(&package, artifact);
    context.build_script_mentions = script
        .as_deref()
        .is_some_and(|script| mentions_artifact(script, artifact));
    context
}

fn detect_build_script(package: &Value) -> (Option<String>, Option<String>) {
    let Some(scripts) = package.get("scripts").and_then(Value::as_object) else {
        return (None, None);
    };
    let mut candidates: Vec<String> = vec!["build".to_owned()];
    let mut build_variants: Vec<&String> = scripts
        .keys()
        .filter(|key| key.starts_with("build:"))
        .collect();
    build_variants.sort();
    candidates.extend(build_variants.into_iter().cloned());
    candidates.extend(
        ["compile", "prepack", "prepare"]
            .into_iter()
            .map(str::to_owned),
    );

    for key in candidates {
        if let Some(Value::String(script)) = scripts.get(&key) {
            return (Some(key), Some(script.clone()));
        }
    }
    (None, None)
}

fn package_has_dependency(package: &Value, name: &str) -> bool {
    [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ]
    .iter()
    .any(|key| {
        package
            .get(*key)
            .and_then(Value::as_object)
            .is_some_and(|map| map.keys().any(|dep| dep.eq_ignore_ascii_case(name)))
    })
}

fn detect_framework(
    package: &Value,
    configs: &[&str],
    build_script: Option<&str>,
) -> Option<&'static str> {
    let script = build_script.unwrap_or_default().to_ascii_lowercase();
    let has_dep = |name: &str| package_has_dependency(package, name);
    let has_config = |prefix: &str| configs.iter().any(|config| config.starts_with(prefix));

    if has_dep("next") || has_config("next.config.") || script.contains("next") {
        return Some("Next.js");
    }
    if has_dep("vite") || has_config("vite.config.") || script.contains("vite") {
        return Some("Vite");
    }
    if has_dep("react-scripts") || script.contains("react-scripts") {
        return Some("Create React App");
    }
    if has_dep("@angular/cli") || configs.contains(&"angular.json") || script.contains("ng build") {
        return Some("Angular");
    }
    if has_dep("astro") || has_config("astro.config.") {
        return Some("Astro");
    }
    if has_dep("nuxt") || has_config("nuxt.config.") {
        return Some("Nuxt");
    }
    if has_dep("@sveltejs/kit") || configs.contains(&"svelte.config.js") {
        return Some("SvelteKit");
    }
    if has_dep("gatsby") || has_config("gatsby-config.") {
        return Some("Gatsby");
    }
    if has_dep("@remix-run/dev") || configs.contains(&"remix.config.js") {
        return Some("Remix");
    }
    if has_dep("parcel") || script.contains("parcel") {
        return Some("Parcel");
    }
    if has_dep("esbuild") || script.contains("esbuild") {
        return Some("esbuild");
    }
    if has_dep("tsup") || script.contains("tsup") {
        return Some("tsup");
    }
    if (has_dep("typescript") || script.contains("tsc")) && configs.contains(&"tsconfig.json") {
        return Some("TypeScript");
    }
    if has_dep("webpack") || has_config("webpack.config.") || script.contains("webpack") {
        return Some("webpack");
    }
    if has_dep("rollup") || has_config("rollup.config.") || script.contains("rollup") {
        return Some("Rollup");
    }
    None
}

fn entrypoint_mentions(package: &Value, artifact: &str) -> bool {
    [
        "main", "module", "types", "typings", "exports", "files", "bin", "browser",
    ]
    .iter()
    .filter_map(|key| package.get(*key))
    .any(|value| json_mentions(value, artifact, 0))
}

fn json_mentions(value: &Value, artifact: &str, depth: usize) -> bool {
    if depth > MAX_JSON_DEPTH {
        return false;
    }
    match value {
        Value::String(text) => mentions_artifact(text, artifact),
        Value::Array(items) => items
            .iter()
            .any(|item| json_mentions(item, artifact, depth + 1)),
        Value::Object(map) => map
            .values()
            .any(|item| json_mentions(item, artifact, depth + 1)),
        _ => false,
    }
}

fn mentions_artifact(text: &str, artifact: &str) -> bool {
    let normalized = text.replace('\\', "/");
    if normalized == artifact
        || normalized.starts_with(&format!("{artifact}/"))
        || normalized.ends_with(&format!("/{artifact}"))
        || normalized.contains(&format!("/{artifact}/"))
    {
        return true;
    }
    normalized
        .split(|character: char| character.is_whitespace() || "=,:;\"'`()[]{}".contains(character))
        .any(|token| token.trim_end_matches('/') == artifact)
}

/// Top-level artifact entries and structure markers.
#[derive(Debug, Default)]
struct TopLevel {
    protected: Vec<String>,
    unknown_files: Vec<String>,
    symlinks: Vec<String>,
    special: Vec<String>,
    markers: StructureMarkers,
    truncated: bool,
    unreadable: bool,
}

fn inspect_top_level(path: &Path, artifact: &str) -> TopLevel {
    let mut top = TopLevel::default();
    let Ok(listing) = verify::list_names(path, verify::MAX_LISTED_ENTRIES) else {
        top.unreadable = true;
        return top;
    };
    top.truncated = listing.truncated;

    for name in listing.names {
        if is_node_protected_name(&name, artifact) {
            top.protected.push(name);
            continue;
        }
        match std::fs::symlink_metadata(path.join(&name)) {
            Ok(metadata) if metadata.file_type().is_symlink() => top.symlinks.push(name),
            Ok(metadata) if metadata.file_type().is_dir() => {
                update_markers(&mut top.markers, &name, true);
            }
            Ok(metadata) if metadata.file_type().is_file() => {
                if is_known_generated_file(&name, artifact) {
                    update_markers(&mut top.markers, &name, false);
                } else {
                    top.unknown_files.push(name);
                }
            }
            Ok(_) => top.special.push(name),
            Err(_) => top.unreadable = true,
        }
    }

    top
}

/// Bounded deep sample for protected content and special-file evidence.
#[derive(Debug, Default)]
struct DeepProbe {
    protected: Vec<String>,
    symlinks: Vec<String>,
    special: Vec<String>,
    markers: StructureMarkers,
    unreadable: bool,
    truncated: bool,
}

fn probe_deep(path: &Path, artifact: &str) -> DeepProbe {
    let mut probe = DeepProbe::default();
    let mut pending = vec![(path.to_path_buf(), 0_usize)];
    let mut inspected = 0_usize;

    while let Some((current, depth)) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            probe.unreadable = true;
            continue;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                probe.unreadable = true;
                continue;
            };
            inspected = inspected.saturating_add(1);
            if inspected > MAX_DEEP_ENTRIES {
                probe.truncated = true;
                return probe;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_node_protected_name(&name, artifact) {
                probe.protected.push(name);
                continue;
            }
            let Ok(file_type) = entry.file_type() else {
                probe.unreadable = true;
                continue;
            };
            if file_type.is_symlink() {
                probe.symlinks.push(name);
            } else if file_type.is_dir() {
                if depth < MAX_DEEP_DEPTH {
                    pending.push((entry.path(), depth + 1));
                } else {
                    probe.truncated = true;
                }
            } else if file_type.is_file() {
                update_markers(&mut probe.markers, &name, false);
            } else {
                probe.special.push(name);
            }
        }
    }

    probe
}

fn require_review(risk: &mut CandidateRisk, eligibility: &mut CleanupEligibility) {
    if *risk == CandidateRisk::Low {
        *risk = CandidateRisk::Review;
    }
    if *eligibility == CleanupEligibility::PlanningEligible {
        *eligibility = CleanupEligibility::ReviewRequired;
    }
}

fn mark_protected_names(
    evidence: &mut Vec<Evidence>,
    risk: &mut CandidateRisk,
    eligibility: &mut CleanupEligibility,
    names: &[String],
    location: &str,
) {
    if names.is_empty() {
        return;
    }
    *risk = CandidateRisk::Protected;
    *eligibility = CleanupEligibility::Protected;
    evidence.push(Evidence::new(
        EvidenceKind::ProtectedContent,
        format!(
            "{location} contains protected entries: {}",
            summarize_names(names)
        ),
    ));
}

fn summarize_names(names: &[String]) -> String {
    const SHOWN: usize = 4;
    let mut text = names
        .iter()
        .take(SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > SHOWN {
        use std::fmt::Write as _;
        let _ignored = write!(text, " (+{} more)", names.len() - SHOWN);
    }
    text
}

/// Build a build-output candidate for `dist`, `build`, `out` or `.next`.
///
/// The directory name alone is never enough. Project context, artifact
/// structure and a bounded inspection of protected content are combined; any
/// uncertainty keeps the candidate review-only.
#[must_use]
#[allow(clippy::too_many_lines)] // explicit evidence assembly keeps the policy auditable
pub fn build_candidate(summary: &DirectorySummary) -> Option<Candidate> {
    if summary.apparent_bytes == 0 {
        return None;
    }

    let name = summary.path.file_name()?.to_str()?;
    if !is_artifact_name(name) {
        return None;
    }
    let artifact = name.to_ascii_lowercase();
    let context = project_context(&summary.path, &artifact);
    let top = inspect_top_level(&summary.path, &artifact);
    let deep = probe_deep(&summary.path, &artifact);
    let markers = merge_markers(&top.markers, &deep.markers);

    let path_is_dependency = summary.path.components().any(|component| {
        let name = component.as_os_str().to_string_lossy();
        name.eq_ignore_ascii_case("node_modules")
            || name.eq_ignore_ascii_case(".git")
            || name.eq_ignore_ascii_case(".github")
    });

    let mut evidence = vec![
        Evidence::new(EvidenceKind::Name, format!("directory named {name}")),
        Evidence::new(
            EvidenceKind::Structure,
            "candidate covers only the artifact directory; source, configuration, package manifests, lockfiles, credentials, databases and node_modules are protected",
        ),
        size_evidence(summary),
    ];

    if let Some(root) = &context.root {
        evidence.push(Evidence::new(
            EvidenceKind::ProjectContext,
            if context.ancestor_only {
                format!(
                    "package.json found in ancestor project directory {}",
                    root.display()
                )
            } else {
                format!(
                    "immediate project directory {} contains package.json",
                    root.display()
                )
            },
        ));
    } else {
        evidence.push(Evidence::new(
            EvidenceKind::ProjectContext,
            "no package.json found in the immediate project directory or nearby ancestors",
        ));
    }
    if context.manifest_invalid {
        evidence.push(Evidence::new(
            EvidenceKind::ProjectContext,
            "package.json could not be read or parsed as a JSON object",
        ));
    }
    if let Some(framework) = context.framework {
        evidence.push(Evidence::new(
            EvidenceKind::ProjectContext,
            format!("project declares or configures {framework}"),
        ));
    }
    if let Some(script_name) = &context.build_script_name {
        evidence.push(Evidence::new(
            EvidenceKind::ProjectContext,
            format!("package.json declares a {script_name} script"),
        ));
    }
    if context.entrypoint_mentions {
        evidence.push(Evidence::new(
            EvidenceKind::ProjectContext,
            "package.json entry points or published files reference this artifact name",
        ));
    }
    if context.build_script_mentions {
        evidence.push(Evidence::new(
            EvidenceKind::ProjectContext,
            "the project build script references this artifact name",
        ));
    }

    let marker_text = marker_summary(&markers);
    if !marker_text.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!("artifact structure: {marker_text}"),
        ));
    }

    let mut risk = CandidateRisk::Review;
    let mut eligibility = CleanupEligibility::ReviewRequired;
    let mut confidence = if context.root.is_some() {
        CandidateConfidence::Medium
    } else {
        CandidateConfidence::Low
    };

    if path_is_dependency {
        evidence.push(Evidence::new(
            EvidenceKind::ProtectedContent,
            "artifact is inside a node_modules dependency tree or a .git directory",
        ));
        risk = CandidateRisk::Protected;
        eligibility = CleanupEligibility::Protected;
    }

    if !top.protected.is_empty() {
        mark_protected_names(
            &mut evidence,
            &mut risk,
            &mut eligibility,
            &top.protected,
            "artifact top level",
        );
    }
    if !deep.protected.is_empty() {
        mark_protected_names(
            &mut evidence,
            &mut risk,
            &mut eligibility,
            &deep.protected,
            "artifact tree",
        );
    }

    let mut uncertain = path_is_dependency;

    if top.unreadable {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "top level could not be inspected; contents cannot be verified",
        ));
        uncertain = true;
    }
    if top.truncated {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "top-level listing was truncated; not every entry could be verified",
        ));
        uncertain = true;
    }
    if !top.symlinks.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "top level contains symlinks whose targets cannot be verified: {}",
                summarize_names(&top.symlinks)
            ),
        ));
        uncertain = true;
    }
    if !top.special.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "top level contains special files that cannot be verified: {}",
                summarize_names(&top.special)
            ),
        ));
        uncertain = true;
    }
    if !top.unknown_files.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "unknown top-level files require review: {}",
                summarize_names(&top.unknown_files)
            ),
        ));
        uncertain = true;
    }
    if deep.unreadable {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "some artifact entries could not be read; contents cannot be verified",
        ));
        uncertain = true;
    }
    if !deep.symlinks.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "artifact tree contains symlinks whose targets cannot be verified: {}",
                summarize_names(&deep.symlinks)
            ),
        ));
        uncertain = true;
    }
    if !deep.special.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "artifact tree contains special files that cannot be verified: {}",
                summarize_names(&deep.special)
            ),
        ));
        uncertain = true;
    }
    if deep.truncated {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "deep artifact sample reached its bounded cap; the planner's full-tree fingerprint verifies the rest",
        ));
    }
    if (markers.next_export || markers.next_build) && !context.next_context {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "Next.js build metadata is present without Next.js project context",
        ));
        uncertain = true;
    }

    let immediate_manifest =
        context.root.is_some() && !context.ancestor_only && !context.manifest_invalid;
    if !immediate_manifest {
        evidence.push(Evidence::new(
            EvidenceKind::ProjectContext,
            "a valid immediate project package.json is required for automatic planning",
        ));
        uncertain = true;
    }

    let rich = markers.assets_dir
        || markers.script_or_style
        || markers.declarations
        || markers.manifest
        || markers.next_export
        || markers.next_build;
    let context_evidence =
        context.build_script_mentions || context.framework.is_some() || context.entrypoint_mentions;
    let script_with_structure = context.build_script_name.is_some()
        && (markers.assets_dir || markers.manifest || markers.next_export || markers.next_build);
    let supported = context_evidence || script_with_structure;
    let distinctive = match artifact.as_str() {
        ".next" => markers.next_build && context.next_context,
        "out" => markers.next_export && context.next_context,
        "build" => markers.manifest,
        "dist" => {
            markers.manifest
                || (markers.assets_dir && (markers.index_html || markers.script_or_style))
                || (markers.declarations && context.entrypoint_mentions)
        }
        _ => false,
    };

    let eligible = !uncertain
        && risk != CandidateRisk::Protected
        && if artifact == ".next" {
            context.next_context && markers.next_build
        } else if distinctive {
            true
        } else {
            supported && rich
        };

    if eligible {
        risk = CandidateRisk::Low;
        eligibility = CleanupEligibility::PlanningEligible;
        confidence = CandidateConfidence::High;
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "generated build output is supported by project and artifact evidence",
        ));
    } else if risk != CandidateRisk::Protected {
        require_review(&mut risk, &mut eligibility);
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "classification requires review: project context, artifact structure or content is incomplete or uncertain",
        ));
    }

    let description = match eligibility {
        CleanupEligibility::PlanningEligible => {
            "Verified Node.js build output; generated from the project, not source or dependencies"
        }
        CleanupEligibility::Protected => {
            "Node.js build output; protected content or configuration prevents cleanup"
        }
        CleanupEligibility::ReviewRequired => {
            "Node.js build output; project, structure or content evidence requires review"
        }
    };

    finalize(CandidateDraft {
        path: summary.path.clone(),
        category: CandidateCategory::NodeBuild,
        source: CandidateSource::NodeArtifacts,
        apparent_size: summary.apparent_bytes,
        allocated_size: summary.allocated_bytes,
        file_count: Some(summary.files),
        directory_count: Some(summary.directories),
        description: description.to_owned(),
        evidence,
        risk,
        confidence,
        eligibility,
    })
    .ok()
}

/// Build a Yarn cache candidate.
#[must_use]
pub fn yarn_candidate(located: &LocatedPath, summary: &DirectorySummary) -> AdapterOutcome {
    let path = located.path.as_path();
    let mut outcome = AdapterOutcome::new();

    let versioned = verify::any_versioned_dir(path);
    let berry = verify::any_file_with_prefix(path, "npm-");
    if !versioned && !berry {
        if located.origin == crate::discovery::env::PathOrigin::Configuration {
            outcome.warn(
                path,
                DiscoveryWarningKind::VerificationFailed,
                "directory does not contain a Yarn cache layout",
            );
        }
        return outcome;
    }

    let mut evidence = vec![
        origin_evidence(located.origin, "Yarn cache"),
        Evidence::new(
            EvidenceKind::Structure,
            if versioned {
                "contains a versioned Yarn cache directory"
            } else {
                "contains Yarn Berry cache archives"
            },
        ),
        size_evidence(summary),
    ];
    let mut risk = CandidateRisk::Low;
    let mut eligibility = CleanupEligibility::PlanningEligible;
    mark_protected(
        &mut evidence,
        &mut risk,
        &mut eligibility,
        &protected_entries(path),
    );

    outcome.push(CandidateDraft {
        path: path.to_path_buf(),
        category: CandidateCategory::NodeCache,
        source: CandidateSource::NodeArtifacts,
        apparent_size: summary.apparent_bytes,
        allocated_size: summary.allocated_bytes,
        file_count: Some(summary.files),
        directory_count: Some(summary.directories),
        description: "Verified Yarn package cache".to_owned(),
        evidence,
        risk,
        confidence: if versioned {
            CandidateConfidence::High
        } else {
            CandidateConfidence::Medium
        },
        eligibility,
    });
    outcome
}

/// Build a pnpm store candidate.
#[must_use]
pub fn pnpm_candidate(located: &LocatedPath, summary: &DirectorySummary) -> AdapterOutcome {
    let path = located.path.as_path();
    let mut outcome = AdapterOutcome::new();

    if !verify::any_versioned_dir(path) {
        if located.origin == crate::discovery::env::PathOrigin::Configuration {
            outcome.warn(
                path,
                DiscoveryWarningKind::VerificationFailed,
                "directory does not contain a versioned pnpm store",
            );
        }
        return outcome;
    }

    let mut evidence = vec![
        origin_evidence(located.origin, "pnpm store"),
        Evidence::new(EvidenceKind::Structure, "contains a versioned pnpm store"),
        size_evidence(summary),
    ];
    let mut risk = CandidateRisk::Low;
    let mut eligibility = CleanupEligibility::PlanningEligible;
    mark_protected(
        &mut evidence,
        &mut risk,
        &mut eligibility,
        &protected_entries(path),
    );

    outcome.push(CandidateDraft {
        path: path.to_path_buf(),
        category: CandidateCategory::NodeCache,
        source: CandidateSource::NodeArtifacts,
        apparent_size: summary.apparent_bytes,
        allocated_size: summary.allocated_bytes,
        file_count: Some(summary.files),
        directory_count: Some(summary.directories),
        description: "Verified pnpm content-addressable store".to_owned(),
        evidence,
        risk,
        confidence: CandidateConfidence::High,
        eligibility,
    });
    outcome
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{build_candidate, node_modules_candidate, pnpm_candidate, yarn_candidate};
    use crate::core::candidate::{
        CandidateApplication, CandidateCategory, CandidateRisk, CleanupEligibility,
    };
    use crate::core::scan::DirectorySummary;
    use crate::discovery::env::{LocatedPath, PathOrigin};

    fn summary(path: &Path, bytes: u64) -> DirectorySummary {
        DirectorySummary {
            path: path.to_path_buf(),
            depth: 2,
            apparent_bytes: bytes,
            allocated_bytes: Some(bytes),
            files: 10,
            directories: 3,
        }
    }

    fn project() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("package.json"), br#"{"name":"app"}"#).expect("write");
        dir
    }

    fn project_with(package: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("package.json"), package).expect("write");
        dir
    }

    fn write(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(path, bytes).expect("write file");
    }

    fn artifact(project: &Path, name: &str) -> PathBuf {
        let path = project.join(name);
        std::fs::create_dir_all(&path).expect("mkdir");
        path
    }

    fn build_script_project() -> tempfile::TempDir {
        project_with(
            r#"{"name":"app","scripts":{"build":"vite build"},"devDependencies":{"vite":"^5"}}"#,
        )
    }

    fn eligible_dist(project: &Path) -> PathBuf {
        let dist = artifact(project, "dist");
        write(&dist.join("index.html"), b"<html></html>");
        write(&dist.join("assets/app.js"), b"console.log(1)");
        write(&dist.join("assets/app.css"), b"body{}");
        dist
    }

    #[test]
    fn node_modules_in_a_project_is_review_with_high_confidence() {
        let project = project();
        let modules = project.path().join("node_modules");
        std::fs::create_dir(&modules).expect("mkdir");

        let candidate = node_modules_candidate(&summary(&modules, 500)).expect("candidate");
        assert_eq!(candidate.category, CandidateCategory::NodeModules);
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert_eq!(
            candidate.confidence,
            crate::core::candidate::CandidateConfidence::High
        );
    }

    #[test]
    fn node_modules_without_context_is_low_confidence_but_still_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        let modules = dir.path().join("node_modules");
        std::fs::create_dir(&modules).expect("mkdir");

        let candidate = node_modules_candidate(&summary(&modules, 500)).expect("candidate");
        assert_eq!(
            candidate.confidence,
            crate::core::candidate::CandidateConfidence::Low
        );
        assert_eq!(candidate.risk, CandidateRisk::Review);
    }

    #[test]
    fn node_modules_inside_a_config_directory_is_protected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let modules = dir.path().join(".config/app/node_modules");
        std::fs::create_dir_all(&modules).expect("mkdir");

        let candidate = node_modules_candidate(&summary(&modules, 500)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Protected);
    }

    #[test]
    fn dist_with_vite_build_evidence_is_eligible() {
        let project = build_script_project();
        let dist = eligible_dist(project.path());

        let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
        assert_eq!(candidate.category, CandidateCategory::NodeBuild);
        assert_eq!(candidate.application, Some(CandidateApplication::Node));
        assert_eq!(
            candidate.application.map(CandidateApplication::as_str),
            Some("nodejs")
        );
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
        assert_eq!(
            candidate.confidence,
            crate::core::candidate::CandidateConfidence::High
        );
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("Vite"))
        );
    }

    #[test]
    fn build_with_create_react_app_manifest_is_eligible() {
        let project = project_with(
            r#"{"name":"app","scripts":{"build":"react-scripts build"},"devDependencies":{"react-scripts":"5"}}"#,
        );
        let build = artifact(project.path(), "build");
        write(&build.join("asset-manifest.json"), b"{}");
        write(&build.join("index.html"), b"<html></html>");
        write(&build.join("static/js/main.js"), b"console.log(1)");

        let candidate = build_candidate(&summary(&build, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
    }

    #[test]
    fn out_with_next_static_export_is_eligible() {
        let project = project_with(r#"{"name":"app","dependencies":{"next":"^14"}}"#);
        let out = artifact(project.path(), "out");
        write(&out.join("index.html"), b"<html></html>");
        write(&out.join("_next/static/chunks/app.js"), b"console.log(1)");

        let candidate = build_candidate(&summary(&out, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("Next.js"))
        );
    }

    #[test]
    fn next_export_without_next_context_is_review() {
        let project = project_with(r#"{"name":"app","scripts":{"build":"vite build"}}"#);
        let out = artifact(project.path(), "out");
        write(&out.join("index.html"), b"<html></html>");
        write(&out.join("_next/static/chunks/app.js"), b"console.log(1)");

        let candidate = build_candidate(&summary(&out, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("without Next.js project context"))
        );
    }

    #[test]
    fn next_build_with_metadata_is_eligible() {
        let project = project_with(r#"{"name":"app","dependencies":{"next":"^14"}}"#);
        write(&project.path().join("next.config.js"), b"module.exports={}");
        let next = artifact(project.path(), ".next");
        write(&next.join("BUILD_ID"), b"build-id");
        write(&next.join("build-manifest.json"), b"{}");
        write(&next.join("server/app/page.js"), b"export default 1");
        write(&next.join("static/chunks/app.js"), b"console.log(1)");

        let candidate = build_candidate(&summary(&next, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
    }

    #[test]
    fn generic_dist_without_a_project_manifest_is_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        // Keep the artifact below the ancestor search window so a host-level
        // package.json cannot accidentally provide context.
        let dist = artifact(&dir.path().join("one/two"), "dist");
        write(&dist.join("app.js"), b"console.log(1)");

        let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert_eq!(
            candidate.confidence,
            crate::core::candidate::CandidateConfidence::Low
        );
    }

    #[test]
    fn a_valid_manifest_without_build_evidence_is_review() {
        let project = project_with(r#"{"name":"app"}"#);
        let dist = artifact(project.path(), "dist");
        write(&dist.join("app.js"), b"console.log(1)");

        let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn unknown_directory_structure_without_markers_is_review() {
        let project = build_script_project();
        let dist = artifact(project.path(), "dist");
        write(&dist.join("weird/notes.xyz"), b"user");

        let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn ambiguous_build_script_without_structure_is_review() {
        let project = project_with(r#"{"name":"app","scripts":{"build":"echo hi"}}"#);
        let dist = artifact(project.path(), "dist");
        write(&dist.join("app.js"), b"console.log(1)");

        let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn ambiguous_ancestor_project_is_review() {
        let project = build_script_project();
        let dist = artifact(&project.path().join("src"), "dist");
        write(&dist.join("index.html"), b"<html></html>");
        write(&dist.join("assets/app.js"), b"console.log(1)");

        let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("ancestor project"))
        );
    }

    #[test]
    fn nested_projects_are_classified_independently() {
        let root = build_script_project();
        let root_dist = eligible_dist(root.path());
        let nested_project = root.path().join("packages/foo");
        std::fs::create_dir_all(&nested_project).expect("mkdir");
        std::fs::write(
            nested_project.join("package.json"),
            br#"{"name":"foo","scripts":{"build":"vite build"},"devDependencies":{"vite":"^5"}}"#,
        )
        .expect("write");
        let nested_dist = eligible_dist(&nested_project);

        let root_candidate = build_candidate(&summary(&root_dist, 100)).expect("root");
        let nested_candidate = build_candidate(&summary(&nested_dist, 100)).expect("nested");
        assert_eq!(
            root_candidate.eligibility,
            CleanupEligibility::PlanningEligible
        );
        assert_eq!(
            nested_candidate.eligibility,
            CleanupEligibility::PlanningEligible
        );
        assert_ne!(root_candidate.id, nested_candidate.id);
    }

    #[test]
    fn multiple_artifacts_in_one_project_are_separate_candidates() {
        let project = project_with(
            r#"{"name":"app","scripts":{"build":"react-scripts build"},"devDependencies":{"react-scripts":"5"}}"#,
        );
        let dist = eligible_dist(project.path());
        let build = artifact(project.path(), "build");
        write(&build.join("asset-manifest.json"), b"{}");
        write(&build.join("index.html"), b"<html></html>");

        let dist_candidate = build_candidate(&summary(&dist, 100)).expect("dist");
        let build_candidate = build_candidate(&summary(&build, 100)).expect("build");
        assert_ne!(dist_candidate.id, build_candidate.id);
        assert_eq!(
            dist_candidate.eligibility,
            CleanupEligibility::PlanningEligible
        );
        assert_eq!(
            build_candidate.eligibility,
            CleanupEligibility::PlanningEligible
        );
    }

    #[test]
    fn unknown_top_level_files_require_review() {
        let project = build_script_project();
        let dist = eligible_dist(project.path());
        write(&dist.join("notes.xyz"), b"user");

        let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("notes.xyz"))
        );
    }

    #[test]
    fn source_and_configuration_files_are_protected() {
        for name in [
            "source.ts",
            "component.tsx",
            "src/app.js",
            "config/app.json",
            "public/logo.png",
            "node_modules/pkg/index.js",
        ] {
            let project = build_script_project();
            let dist = eligible_dist(project.path());
            write(&dist.join(name), b"user");

            let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
            assert_eq!(
                candidate.risk,
                CandidateRisk::Protected,
                "{name} must be protected"
            );
            assert_eq!(candidate.eligibility, CleanupEligibility::Protected);
        }
    }

    #[test]
    fn credentials_env_and_databases_are_protected() {
        for name in [
            ".env.local",
            "credentials.json",
            "state.db",
            "state.db-wal",
            "state.sqlite3",
        ] {
            let project = build_script_project();
            let dist = eligible_dist(project.path());
            write(&dist.join(name), b"secret");

            let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
            assert_eq!(
                candidate.risk,
                CandidateRisk::Protected,
                "{name} must be protected"
            );
        }
    }

    #[test]
    fn a_package_manifest_inside_dist_is_protected() {
        let project = build_script_project();
        let dist = eligible_dist(project.path());
        write(&dist.join("package.json"), b"{}");

        let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Protected);
        assert_eq!(candidate.eligibility, CleanupEligibility::Protected);
    }

    #[test]
    fn next_generated_package_manifest_is_allowed() {
        let project = project_with(r#"{"name":"app","dependencies":{"next":"^14"}}"#);
        let next = artifact(project.path(), ".next");
        write(&next.join("BUILD_ID"), b"build-id");
        write(&next.join("package.json"), b"{\"type\":\"commonjs\"}");
        write(&next.join("server/app/page.js"), b"export default 1");

        let candidate = build_candidate(&summary(&next, 100)).expect("candidate");
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
    }

    #[test]
    fn an_artifact_inside_node_modules_is_protected() {
        let project = build_script_project();
        let package = project.path().join("node_modules/pkg");
        std::fs::create_dir_all(&package).expect("mkdir");
        std::fs::write(package.join("package.json"), br#"{"name":"pkg"}"#).expect("write");
        let dist = artifact(&package, "dist");
        write(&dist.join("index.js"), b"module.exports=1");

        let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Protected);
        assert_eq!(candidate.eligibility, CleanupEligibility::Protected);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_top_level_entries_require_review() {
        let project = build_script_project();
        let dist = eligible_dist(project.path());
        std::os::unix::fs::symlink("/tmp", dist.join("link")).expect("symlink");

        let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[cfg(unix)]
    #[test]
    fn nested_symlinks_require_review() {
        let project = build_script_project();
        let dist = eligible_dist(project.path());
        std::os::unix::fs::symlink("/tmp", dist.join("assets/link")).expect("symlink");

        let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[cfg(unix)]
    #[test]
    fn special_files_require_review() {
        use std::os::unix::net::UnixListener;

        let project = build_script_project();
        let dist = eligible_dist(project.path());
        let _socket = UnixListener::bind(dist.join("assets/socket")).expect("socket");

        let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn truncated_top_level_listing_requires_review() {
        let project = build_script_project();
        let dist = eligible_dist(project.path());
        for index in 0..crate::discovery::verify::MAX_LISTED_ENTRIES + 5 {
            write(&dist.join(format!("file{index}.js")), b"x");
        }

        let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn capped_deep_sample_remains_eligible() {
        let project = build_script_project();
        let dist = artifact(project.path(), "dist");
        write(&dist.join("index.html"), b"<html></html>");
        for index in 0..super::MAX_DEEP_ENTRIES + 5 {
            write(&dist.join(format!("assets/file{index}.js")), b"x");
        }

        let candidate = build_candidate(&summary(&dist, 100)).expect("candidate");
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("bounded cap"))
        );
    }

    #[test]
    fn traversal_paths_are_rejected() {
        let project = build_script_project();
        let dist = eligible_dist(project.path());
        let traversal = project
            .path()
            .join("..")
            .join(project.path().file_name().expect("name"))
            .join("dist");

        assert!(build_candidate(&summary(&traversal, 100)).is_none());
        assert!(dist.is_dir());
    }

    #[test]
    fn a_missing_deep_probe_is_recorded_as_unreadable() {
        let dir = tempfile::tempdir().expect("temp dir");
        let probe = super::probe_deep(&dir.path().join("missing"), "dist");
        assert!(probe.unreadable);
    }

    #[test]
    fn yarn_cache_requires_structure() {
        let dir = tempfile::tempdir().expect("temp dir");
        let located = LocatedPath {
            path: dir.path().to_path_buf(),
            origin: PathOrigin::PlatformDefault,
        };
        assert!(
            yarn_candidate(&located, &summary(dir.path(), 100))
                .candidates
                .is_empty()
        );

        std::fs::create_dir(dir.path().join("v6")).expect("mkdir");
        let outcome = yarn_candidate(&located, &summary(dir.path(), 100));
        assert_eq!(outcome.candidates.len(), 1);
        assert_eq!(outcome.candidates[0].risk, CandidateRisk::Low);
        assert_eq!(
            outcome.candidates[0].eligibility,
            CleanupEligibility::PlanningEligible
        );
    }

    #[test]
    fn pnpm_store_requires_a_versioned_directory() {
        let dir = tempfile::tempdir().expect("temp dir");
        let located = LocatedPath {
            path: dir.path().to_path_buf(),
            origin: PathOrigin::PlatformDefault,
        };
        assert!(
            pnpm_candidate(&located, &summary(dir.path(), 100))
                .candidates
                .is_empty()
        );

        std::fs::create_dir(dir.path().join("v3")).expect("mkdir");
        assert_eq!(
            pnpm_candidate(&located, &summary(dir.path(), 100))
                .candidates
                .len(),
            1
        );
    }
}
