//! Cleanup candidate models.
//!
//! A candidate is a *description of discovered data*, never permission to
//! delete it. Every candidate carries the evidence that produced it, a risk
//! classification, a confidence level and an eligibility marker for future
//! planning milestones. Discovery never mutates anything.
//!
//! Risk, confidence and eligibility are independent axes:
//!
//! * **risk** — how much user or application state could be lost;
//! * **confidence** — how strongly the evidence identifies the path;
//! * **eligibility** — what a later planner may do with it.
//!
//! A high-confidence `node_modules` candidate is still `ReviewRequired`: strong
//! evidence of *what it is* does not make it safe to remove.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::safety::{self, PathValidationError, ValidatedPath};

/// What kind of data a candidate represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandidateCategory {
    /// Platform or user temporary directory.
    Temp,
    /// Generic user cache directory.
    Cache,
    /// Verified npm cache.
    NpmCache,
    /// Verified pip cache.
    PipCache,
    /// Python bytecode cache (`__pycache__`).
    PythonBytecode,
    /// Standalone compiled Python file.
    PythonBytecodeFile,
    /// Python virtual environment.
    PythonVenv,
    /// Node.js dependency tree.
    NodeModules,
    /// Node.js build output.
    NodeBuild,
    /// Verified package-manager cache for Node.js tooling.
    NodeCache,
    /// Verified `OpenCode` cache.
    OpenCodeCache,
    /// `OpenCode` application data, state or configuration that is protected.
    OpenCodeData,
    /// Verified Claude Code cache.
    ClaudeCodeCache,
    /// Claude Code application data, installed versions or state.
    ClaudeCodeData,
    /// Large directory with no more specific classification.
    LargeDirectory,
}

impl CandidateCategory {
    /// Stable identifier used in JSON and filters.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Temp => "temp",
            Self::Cache => "cache",
            Self::NpmCache => "npm_cache",
            Self::PipCache => "pip_cache",
            Self::PythonBytecode => "python_bytecode",
            Self::PythonBytecodeFile => "python_bytecode_file",
            Self::PythonVenv => "python_venv",
            Self::NodeModules => "node_modules",
            Self::NodeBuild => "node_build",
            Self::NodeCache => "node_cache",
            Self::OpenCodeCache => "opencode_cache",
            Self::OpenCodeData => "opencode_data",
            Self::ClaudeCodeCache => "claude_code_cache",
            Self::ClaudeCodeData => "claude_code_data",
            Self::LargeDirectory => "large_directory",
        }
    }

    /// Whether the category is produced by a tree walk rather than a fixed
    /// location. Used to skip the walk when only fixed categories are asked for.
    #[must_use]
    pub fn is_tree_discovered(self) -> bool {
        matches!(
            self,
            Self::PythonBytecode
                | Self::PythonBytecodeFile
                | Self::PythonVenv
                | Self::NodeModules
                | Self::NodeBuild
                | Self::LargeDirectory
        )
    }

    /// Whether the category is informational only.
    #[must_use]
    pub fn is_informational(self) -> bool {
        matches!(self, Self::LargeDirectory)
    }
}

impl fmt::Display for CandidateCategory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Which adapter produced a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandidateSource {
    /// Platform/user temporary directories.
    TempDirectories,
    /// Generic user cache directory.
    UserCache,
    /// npm cache.
    NpmCache,
    /// pip cache.
    PipCache,
    /// Python bytecode and environments.
    PythonArtifacts,
    /// Node.js dependency trees, build output and package caches.
    NodeArtifacts,
    /// `OpenCode` cache, application data, state and configuration.
    OpenCode,
    /// Claude Code cache, application data, installed versions and state.
    ClaudeCode,
    /// Large-directory ranking.
    LargeDirectories,
}

impl CandidateSource {
    /// Stable identifier used in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TempDirectories => "temp_directories",
            Self::UserCache => "user_cache",
            Self::NpmCache => "npm_cache",
            Self::PipCache => "pip_cache",
            Self::PythonArtifacts => "python_artifacts",
            Self::NodeArtifacts => "node_artifacts",
            Self::OpenCode => "opencode",
            Self::ClaudeCode => "claude_code",
            Self::LargeDirectories => "large_directories",
        }
    }

    /// Merge priority: lower wins when two adapters claim the same path.
    #[must_use]
    pub fn priority(self) -> u8 {
        match self {
            Self::OpenCode => 0,
            Self::ClaudeCode => 1,
            Self::NpmCache => 2,
            Self::PipCache => 3,
            Self::UserCache => 4,
            Self::TempDirectories => 5,
            Self::PythonArtifacts => 6,
            Self::NodeArtifacts => 7,
            Self::LargeDirectories => 8,
        }
    }
}

impl fmt::Display for CandidateSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Application whose storage an adapter inspected.
///
/// This is derived from the adapter source, so a candidate never claims an
/// application identity its adapter did not establish. Generic sources
/// (temporary directories, the user cache root and large-directory ranking)
/// have no application identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandidateApplication {
    /// npm package manager cache and state.
    Npm,
    /// pip package-manager cache and self-check state.
    Pip,
    /// Python bytecode and virtual environments.
    Python,
    /// Node.js dependencies, build output and package caches.
    Node,
    /// `OpenCode` application storage.
    OpenCode,
    /// Claude Code application storage.
    ClaudeCode,
    /// `CommandCode` application storage.
    CommandCode,
}

impl CandidateApplication {
    /// Stable identifier used in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pip => "pip",
            Self::Python => "python",
            Self::Node => "nodejs",
            Self::OpenCode => "opencode",
            Self::ClaudeCode => "claude_code",
            Self::CommandCode => "command_code",
        }
    }

    /// Derive the application from the adapter that produced the candidate.
    #[must_use]
    pub fn from_source(source: CandidateSource) -> Option<Self> {
        match source {
            CandidateSource::NpmCache => Some(Self::Npm),
            CandidateSource::PipCache => Some(Self::Pip),
            CandidateSource::PythonArtifacts => Some(Self::Python),
            CandidateSource::NodeArtifacts => Some(Self::Node),
            CandidateSource::OpenCode => Some(Self::OpenCode),
            CandidateSource::ClaudeCode => Some(Self::ClaudeCode),
            CandidateSource::TempDirectories
            | CandidateSource::UserCache
            | CandidateSource::LargeDirectories => None,
        }
    }
}

impl fmt::Display for CandidateApplication {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// How much could be lost if the candidate were removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandidateRisk {
    /// Regenerable data with structural evidence.
    Low,
    /// May contain user or application data; needs a human decision.
    Review,
    /// Configuration, credentials, sessions, databases or unverifiable state.
    Protected,
}

impl CandidateRisk {
    /// Stable identifier used in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Review => "review",
            Self::Protected => "protected",
        }
    }

    /// Higher is more restrictive; used when merging duplicate paths.
    #[must_use]
    pub fn severity(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Review => 1,
            Self::Protected => 2,
        }
    }
}

/// How strongly the evidence identifies the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandidateConfidence {
    /// Name match only.
    Low,
    /// Name plus partial structure.
    Medium,
    /// Name plus structural markers or project context.
    High,
}

impl CandidateConfidence {
    /// Stable identifier used in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// Higher is stronger; used when merging duplicate paths.
    #[must_use]
    pub fn strength(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Medium => 1,
            Self::High => 2,
        }
    }
}

/// What a later planning milestone may do with the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CleanupEligibility {
    /// May enter a cleanup plan, still subject to explicit approval.
    PlanningEligible,
    /// May only enter a plan after individual human review.
    ReviewRequired,
    /// Must never enter a cleanup plan.
    Protected,
}

impl CleanupEligibility {
    /// Stable identifier used in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PlanningEligible => "planning_eligible",
            Self::ReviewRequired => "review_required",
            Self::Protected => "protected",
        }
    }

    /// Higher is more restrictive; used when merging duplicate paths.
    #[must_use]
    pub fn restrictiveness(self) -> u8 {
        match self {
            Self::PlanningEligible => 0,
            Self::ReviewRequired => 1,
            Self::Protected => 2,
        }
    }
}

/// Category of a piece of evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceKind {
    /// Structural markers inside the path.
    Structure,
    /// Name-based classification.
    Name,
    /// Surrounding project files.
    ProjectContext,
    /// Platform or application default location.
    PlatformDefault,
    /// Explicit configuration or environment override.
    Configuration,
    /// Measured size or counts.
    Size,
    /// Protected content detected inside the candidate.
    ProtectedContent,
    /// Relationship to another candidate.
    Relationship,
}

impl EvidenceKind {
    /// Stable identifier used in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Structure => "structure",
            Self::Name => "name",
            Self::ProjectContext => "project_context",
            Self::PlatformDefault => "platform_default",
            Self::Configuration => "configuration",
            Self::Size => "size",
            Self::ProtectedContent => "protected_content",
            Self::Relationship => "relationship",
        }
    }
}

/// One reason a candidate was discovered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// Evidence category.
    pub kind: EvidenceKind,
    /// Human-readable explanation.
    pub detail: String,
}

impl Evidence {
    /// Construct evidence.
    #[must_use]
    pub fn new(kind: EvidenceKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

/// Deterministic candidate identifier.
///
/// Derived from source and path with FNV-1a, so the same candidate keeps the
/// same id across scans and no random source is involved.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CandidateId(String);

impl CandidateId {
    /// Derive an id for a source/path pair.
    #[must_use]
    pub fn derive(source: CandidateSource, path: &Path) -> Self {
        let mut hash = Fnv1a::new();
        hash.write(source.as_str().as_bytes());
        hash.write(b"\0");
        hash.write(path.as_os_str().as_encoded_bytes());
        Self(format!("cf-{:012x}", hash.finish() & 0x0000_ffff_ffff_ffff))
    }

    /// The id as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CandidateId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Minimal FNV-1a, avoiding a dependency for a 64-bit hash.
struct Fnv1a(u64);

impl Fnv1a {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    fn new() -> Self {
        Self(Self::OFFSET)
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(Self::PRIME);
        }
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

/// Input to [`Candidate::build`].
#[derive(Debug, Clone)]
pub struct CandidateDraft {
    /// Absolute path of the candidate.
    pub path: PathBuf,
    /// Category.
    pub category: CandidateCategory,
    /// Source adapter.
    pub source: CandidateSource,
    /// Apparent bytes.
    pub apparent_size: u64,
    /// Allocated bytes when the platform reports them.
    pub allocated_size: Option<u64>,
    /// Regular files below the path, when measured.
    pub file_count: Option<u64>,
    /// Directories below the path, when measured.
    pub directory_count: Option<u64>,
    /// Why the path qualifies.
    pub description: String,
    /// Evidence items; at least one is required.
    pub evidence: Vec<Evidence>,
    /// Risk classification.
    pub risk: CandidateRisk,
    /// Evidence confidence.
    pub confidence: CandidateConfidence,
    /// Future planning eligibility.
    pub eligibility: CleanupEligibility,
}

/// A discovered candidate.
#[derive(Debug, Clone)]
pub struct Candidate {
    /// Deterministic id.
    pub id: CandidateId,
    /// Lexically validated absolute path.
    pub path: ValidatedPath,
    /// Category.
    pub category: CandidateCategory,
    /// Source adapter.
    pub source: CandidateSource,
    /// Application derived from the source adapter, when the source is
    /// application-specific.
    pub application: Option<CandidateApplication>,
    /// Apparent bytes.
    pub apparent_size: u64,
    /// Allocated bytes when available.
    pub allocated_size: Option<u64>,
    /// Regular files below the path, when measured.
    pub file_count: Option<u64>,
    /// Directories below the path, when measured.
    pub directory_count: Option<u64>,
    /// Why the path qualifies.
    pub description: String,
    /// Evidence supporting the candidate.
    pub evidence: Vec<Evidence>,
    /// Risk classification.
    pub risk: CandidateRisk,
    /// Evidence confidence.
    pub confidence: CandidateConfidence,
    /// Future planning eligibility.
    pub eligibility: CleanupEligibility,
    /// Canonical metadata fingerprint captured by an adapter that performed a
    /// complete eligibility audit. The planner requires a matching plan-time
    /// fingerprint before an audited candidate may enter a plan.
    pub audit_fingerprint: Option<String>,
    /// Informational candidates are reported but excluded from aggregate sizes.
    pub informational: bool,
    /// Nearest ancestor candidate, if any.
    pub contained_by: Option<CandidateId>,
    /// Direct child candidates.
    pub contains: Vec<CandidateId>,
}

/// Why a draft could not become a candidate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CandidateError {
    /// The path failed lexical validation.
    #[error("invalid candidate path: {0}")]
    Path(#[from] PathValidationError),
    /// No evidence was supplied.
    #[error("candidate has no evidence")]
    MissingEvidence,
}

impl Candidate {
    /// Validate a draft and derive its deterministic id.
    ///
    /// # Errors
    ///
    /// Returns [`CandidateError`] when the path is not a safe absolute path or
    /// the draft carries no evidence.
    pub fn build(draft: CandidateDraft) -> Result<Self, CandidateError> {
        if draft.evidence.is_empty() {
            return Err(CandidateError::MissingEvidence);
        }
        let path = safety::validate(&draft.path)?;
        let id = CandidateId::derive(draft.source, path.as_path());

        Ok(Self {
            id,
            path,
            category: draft.category,
            source: draft.source,
            application: CandidateApplication::from_source(draft.source),
            apparent_size: draft.apparent_size,
            allocated_size: draft.allocated_size,
            file_count: draft.file_count,
            directory_count: draft.directory_count,
            description: draft.description,
            evidence: draft.evidence,
            risk: draft.risk,
            confidence: draft.confidence,
            eligibility: draft.eligibility,
            audit_fingerprint: None,
            informational: draft.category.is_informational(),
            contained_by: None,
            contains: Vec::new(),
        })
    }

    /// Absolute path.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.path.as_path()
    }

    /// Allocated size when available, otherwise apparent size.
    #[must_use]
    pub fn primary_size(&self) -> u64 {
        crate::core::scan::primary_bytes(self.apparent_size, self.allocated_size)
    }

    /// Stable basis label for [`Candidate::primary_size`].
    #[must_use]
    pub fn size_basis(&self) -> &'static str {
        crate::core::scan::size_basis(self.allocated_size)
    }

    /// Whether apparent size diverges from allocated size by a large factor.
    #[must_use]
    pub fn is_sparse(&self) -> bool {
        crate::core::scan::is_sparse(self.apparent_size, self.allocated_size)
    }

    /// Merge a duplicate candidate into this one conservatively: keep the
    /// higher-priority identity, the most severe risk and the strongest
    /// evidence, and append the other's evidence.
    pub fn merge(&mut self, other: Self) {
        if other.source.priority() < self.source.priority() {
            self.category = other.category;
            self.source = other.source;
            self.description = other.description;
            self.audit_fingerprint = other.audit_fingerprint;
        } else if self.audit_fingerprint.is_none() {
            self.audit_fingerprint = other.audit_fingerprint;
        }
        if other.risk.severity() > self.risk.severity() {
            self.risk = other.risk;
        }
        if other.confidence.strength() > self.confidence.strength() {
            self.confidence = other.confidence;
        }
        if other.eligibility.restrictiveness() > self.eligibility.restrictiveness() {
            self.eligibility = other.eligibility;
        }
        for evidence in other.evidence {
            if !self.evidence.iter().any(|existing| {
                existing.kind == evidence.kind && existing.detail == evidence.detail
            }) {
                self.evidence.push(evidence);
            }
        }
        self.apparent_size = self.apparent_size.max(other.apparent_size);
        self.allocated_size = match (self.allocated_size, other.allocated_size) {
            (Some(left), Some(right)) => Some(left.max(right)),
            _ => None,
        };
        self.file_count = self.file_count.max(other.file_count);
        self.directory_count = self.directory_count.max(other.directory_count);
        self.informational &= other.informational;
        // Identity follows the winning source, never the merged-away one.
        self.application = CandidateApplication::from_source(self.source);
    }
}

/// A group of categories exposed on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CategoryGroup {
    /// Temporary directories.
    Temp,
    /// Generic user caches.
    Cache,
    /// npm cache.
    Npm,
    /// pip cache.
    Pip,
    /// Python artifacts.
    Python,
    /// Node.js artifacts.
    Node,
    /// `OpenCode` cache, application data, state and configuration.
    OpenCode,
    /// Claude Code cache, application data, versions and state.
    Claude,
    /// Large directories.
    Large,
}

impl CategoryGroup {
    /// All groups, in display order.
    pub const ALL: [Self; 9] = [
        Self::Temp,
        Self::Cache,
        Self::Npm,
        Self::Pip,
        Self::Python,
        Self::Node,
        Self::OpenCode,
        Self::Claude,
        Self::Large,
    ];

    /// Stable identifier used on the command line.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Temp => "temp",
            Self::Cache => "cache",
            Self::Npm => "npm",
            Self::Pip => "pip",
            Self::Python => "python",
            Self::Node => "node",
            Self::OpenCode => "opencode",
            Self::Claude => "claude",
            Self::Large => "large",
        }
    }

    /// Parse a group name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|group| group.as_str().eq_ignore_ascii_case(value))
    }

    /// Whether a category belongs to this group.
    #[must_use]
    pub fn includes(self, category: CandidateCategory) -> bool {
        match self {
            Self::Temp => category == CandidateCategory::Temp,
            Self::Cache => category == CandidateCategory::Cache,
            Self::Npm => category == CandidateCategory::NpmCache,
            Self::Pip => category == CandidateCategory::PipCache,
            Self::Python => matches!(
                category,
                CandidateCategory::PythonBytecode
                    | CandidateCategory::PythonBytecodeFile
                    | CandidateCategory::PythonVenv
            ),
            Self::Node => matches!(
                category,
                CandidateCategory::NodeModules
                    | CandidateCategory::NodeBuild
                    | CandidateCategory::NodeCache
            ),
            Self::OpenCode => matches!(
                category,
                CandidateCategory::OpenCodeCache | CandidateCategory::OpenCodeData
            ),
            Self::Claude => matches!(
                category,
                CandidateCategory::ClaudeCodeCache | CandidateCategory::ClaudeCodeData
            ),
            Self::Large => category == CandidateCategory::LargeDirectory,
        }
    }
}

impl fmt::Display for CategoryGroup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Selected category groups for one discovery run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CategorySelection {
    groups: Vec<CategoryGroup>,
}

impl CategorySelection {
    /// Select every group.
    #[must_use]
    pub fn all() -> Self {
        Self {
            groups: CategoryGroup::ALL.to_vec(),
        }
    }

    /// Select no groups.
    #[must_use]
    pub fn none() -> Self {
        Self { groups: Vec::new() }
    }

    /// Build from group names, rejecting unknown ones.
    ///
    /// # Errors
    ///
    /// Returns the first unknown group name.
    pub fn from_names(names: &[&str]) -> Result<Self, String> {
        if names.is_empty() {
            return Ok(Self::all());
        }
        let mut groups = Vec::with_capacity(names.len());
        for name in names {
            let group =
                CategoryGroup::parse(name).ok_or_else(|| format!("unknown category: {name}"))?;
            if !groups.contains(&group) {
                groups.push(group);
            }
        }
        Ok(Self { groups })
    }

    /// Whether a category is selected.
    #[must_use]
    pub fn includes(&self, category: CandidateCategory) -> bool {
        self.groups.iter().any(|group| group.includes(category))
    }

    /// Whether any tree-discovered category is selected.
    #[must_use]
    pub fn wants_tree(&self) -> bool {
        self.groups.iter().any(|group| {
            matches!(
                group,
                CategoryGroup::Python | CategoryGroup::Node | CategoryGroup::Large
            )
        })
    }

    /// Whether a group is selected.
    #[must_use]
    pub fn has_group(&self, group: CategoryGroup) -> bool {
        self.groups.contains(&group)
    }

    /// Selected groups.
    #[must_use]
    pub fn groups(&self) -> &[CategoryGroup] {
        &self.groups
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{
        Candidate, CandidateApplication, CandidateCategory, CandidateConfidence, CandidateDraft,
        CandidateError, CandidateId, CandidateRisk, CandidateSource, CategoryGroup,
        CategorySelection, CleanupEligibility, Evidence, EvidenceKind,
    };

    fn draft(path: &str) -> CandidateDraft {
        CandidateDraft {
            path: PathBuf::from(path),
            category: CandidateCategory::Cache,
            source: CandidateSource::UserCache,
            apparent_size: 100,
            allocated_size: Some(100),
            file_count: Some(1),
            directory_count: Some(0),
            description: "test".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Name, "name")],
            risk: CandidateRisk::Review,
            confidence: CandidateConfidence::Medium,
            eligibility: CleanupEligibility::ReviewRequired,
        }
    }

    #[test]
    fn ids_are_deterministic_and_path_specific() {
        let left = CandidateId::derive(CandidateSource::UserCache, std::path::Path::new("/a/b"));
        let right = CandidateId::derive(CandidateSource::UserCache, std::path::Path::new("/a/b"));
        let other = CandidateId::derive(CandidateSource::UserCache, std::path::Path::new("/a/c"));
        let source = CandidateId::derive(CandidateSource::NpmCache, std::path::Path::new("/a/b"));

        assert_eq!(left, right);
        assert_ne!(left, other);
        assert_ne!(left, source);
        assert!(left.as_str().starts_with("cf-"));
        assert_eq!(left.as_str().len(), 15);
    }

    #[test]
    fn build_rejects_relative_paths() {
        let error = Candidate::build(draft("relative/path")).expect_err("must fail");
        assert!(matches!(error, CandidateError::Path(_)));
    }

    #[test]
    fn build_rejects_missing_evidence() {
        let mut draft = draft("/home/dev/.cache");
        draft.evidence.clear();
        assert_eq!(
            Candidate::build(draft).expect_err("must fail"),
            CandidateError::MissingEvidence
        );
    }

    #[test]
    fn build_sets_informational_from_category() {
        let mut draft = draft("/home/dev/project");
        draft.category = CandidateCategory::LargeDirectory;
        let candidate = Candidate::build(draft).expect("build");
        assert!(candidate.informational);
        assert_eq!(candidate.path(), std::path::Path::new("/home/dev/project"));
    }

    #[test]
    fn merging_prefers_more_specific_source_and_stricter_flags() {
        let mut base = Candidate::build(draft("/home/dev/.cache/npm")).expect("base");
        let mut other = draft("/home/dev/.cache/npm");
        other.source = CandidateSource::NpmCache;
        other.category = CandidateCategory::NpmCache;
        other.risk = CandidateRisk::Low;
        other.confidence = CandidateConfidence::High;
        other.eligibility = CleanupEligibility::PlanningEligible;
        other.evidence = vec![Evidence::new(EvidenceKind::Structure, "cacache")];
        let other = Candidate::build(other).expect("other");

        base.merge(other);
        assert_eq!(base.source, CandidateSource::NpmCache);
        assert_eq!(base.category, CandidateCategory::NpmCache);
        // Stricter flags win even when the more specific source says otherwise.
        assert_eq!(base.risk, CandidateRisk::Review);
        assert_eq!(base.eligibility, CleanupEligibility::ReviewRequired);
        assert_eq!(base.confidence, CandidateConfidence::High);
        assert_eq!(base.evidence.len(), 2);
    }

    #[test]
    fn merging_deduplicates_identical_evidence() {
        let mut base = Candidate::build(draft("/home/dev/.cache")).expect("base");
        let other = Candidate::build(draft("/home/dev/.cache")).expect("other");
        base.merge(other);
        assert_eq!(base.evidence.len(), 1);
    }

    #[test]
    fn category_groups_cover_the_documented_categories() {
        assert!(CategoryGroup::Npm.includes(CandidateCategory::NpmCache));
        assert!(CategoryGroup::Python.includes(CandidateCategory::PythonVenv));
        assert!(CategoryGroup::Node.includes(CandidateCategory::NodeModules));
        assert!(CategoryGroup::OpenCode.includes(CandidateCategory::OpenCodeCache));
        assert!(CategoryGroup::OpenCode.includes(CandidateCategory::OpenCodeData));
        assert!(CategoryGroup::Claude.includes(CandidateCategory::ClaudeCodeCache));
        assert!(CategoryGroup::Claude.includes(CandidateCategory::ClaudeCodeData));
        assert!(CategoryGroup::Large.includes(CandidateCategory::LargeDirectory));
        assert!(!CategoryGroup::Cache.includes(CandidateCategory::NpmCache));
    }

    #[test]
    fn selection_from_names_rejects_unknown_groups() {
        let selection = CategorySelection::from_names(&["npm", "pip"]).expect("valid");
        assert!(selection.includes(CandidateCategory::NpmCache));
        assert!(selection.includes(CandidateCategory::PipCache));
        assert!(!selection.includes(CandidateCategory::NodeModules));
        assert!(!selection.wants_tree());

        assert!(CategorySelection::from_names(&["nope"]).is_err());
    }

    #[test]
    fn empty_selection_means_all() {
        let selection = CategorySelection::from_names(&[]).expect("valid");
        assert!(selection.includes(CandidateCategory::Temp));
        assert!(selection.wants_tree());
        assert!(selection.has_group(CategoryGroup::Large));
    }

    #[test]
    fn tree_selection_is_detected() {
        assert!(
            CategorySelection::from_names(&["node"])
                .expect("valid")
                .wants_tree()
        );
        assert!(
            !CategorySelection::from_names(&["temp", "npm"])
                .expect("valid")
                .wants_tree()
        );
    }

    #[test]
    fn application_is_derived_from_the_source_adapter() {
        assert_eq!(
            CandidateApplication::from_source(CandidateSource::NpmCache),
            Some(CandidateApplication::Npm)
        );
        assert_eq!(
            CandidateApplication::from_source(CandidateSource::PipCache),
            Some(CandidateApplication::Pip)
        );
        assert_eq!(
            CandidateApplication::from_source(CandidateSource::PythonArtifacts),
            Some(CandidateApplication::Python)
        );
        assert_eq!(
            CandidateApplication::from_source(CandidateSource::NodeArtifacts),
            Some(CandidateApplication::Node)
        );
        assert_eq!(
            CandidateApplication::from_source(CandidateSource::OpenCode),
            Some(CandidateApplication::OpenCode)
        );
        assert_eq!(
            CandidateApplication::from_source(CandidateSource::ClaudeCode),
            Some(CandidateApplication::ClaudeCode)
        );
        assert_eq!(
            CandidateApplication::from_source(CandidateSource::TempDirectories),
            None
        );
        assert_eq!(
            CandidateApplication::from_source(CandidateSource::LargeDirectories),
            None
        );
    }

    #[test]
    fn application_follows_the_winning_source_when_merging() {
        let mut base = Candidate::build(draft("/home/dev/.cache/npm")).expect("base");
        assert_eq!(base.application, None);

        let mut other = draft("/home/dev/.cache/npm");
        other.source = CandidateSource::NpmCache;
        other.category = CandidateCategory::NpmCache;
        let other = Candidate::build(other).expect("other");

        base.merge(other);
        assert_eq!(base.source, CandidateSource::NpmCache);
        assert_eq!(base.application, Some(CandidateApplication::Npm));
    }

    #[test]
    fn application_identifiers_are_stable() {
        assert_eq!(CandidateApplication::Npm.as_str(), "npm");
        assert_eq!(CandidateApplication::Pip.as_str(), "pip");
        assert_eq!(CandidateApplication::Python.as_str(), "python");
        assert_eq!(CandidateApplication::Node.as_str(), "nodejs");
        assert_eq!(CandidateApplication::OpenCode.as_str(), "opencode");
        assert_eq!(CandidateApplication::ClaudeCode.as_str(), "claude_code");
        assert_eq!(CandidateApplication::CommandCode.as_str(), "command_code");
    }

    #[test]
    fn categories_report_stable_identifiers() {
        assert_eq!(CandidateCategory::NpmCache.as_str(), "npm_cache");
        assert_eq!(CandidateCategory::OpenCodeCache.as_str(), "opencode_cache");
        assert_eq!(CandidateCategory::OpenCodeData.as_str(), "opencode_data");
        assert_eq!(CandidateSource::OpenCode.as_str(), "opencode");
        assert_eq!(CandidateSource::ClaudeCode.as_str(), "claude_code");
        assert_eq!(
            CandidateCategory::ClaudeCodeCache.as_str(),
            "claude_code_cache"
        );
        assert_eq!(
            CandidateCategory::ClaudeCodeData.as_str(),
            "claude_code_data"
        );
        assert_eq!(CandidateSource::NpmCache.as_str(), "npm_cache");
        assert_eq!(CandidateRisk::Protected.as_str(), "protected");
        assert_eq!(
            CleanupEligibility::ReviewRequired.as_str(),
            "review_required"
        );
        assert_eq!(EvidenceKind::ProtectedContent.as_str(), "protected_content");
    }
}
