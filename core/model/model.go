// Package model defines the versioned investigation interchange format.
package model

import (
	"slices"
	"time"
)

// ReferenceCoverage is limited to observed paths and log tokens.
type ReferenceCoverage struct {
	Paths    int `json:"paths"`
	Logs     int `json:"logs"`
	Patterns int `json:"patterns"`
	Matches  int `json:"matches"`
	Skipped  int `json:"skipped"`
	Rejected int `json:"rejected"`
}

// HashCoverage counts file comparisons separately from signature verification.
type HashCoverage struct {
	Files      int    `json:"files"`
	Indicators int    `json:"indicators"`
	Matches    int    `json:"matches"`
	Revision   string `json:"revision"`
	Checked    string `json:"checked,omitempty"`
}

// Check records coverage independently from whether a detection was found.
type Check struct {
	HashCoverage        *HashCoverage             `json:"hash_coverage,omitempty"`
	JARPolicy           *[2]int                   `json:"jar_api26_api30,omitempty"`
	LegacyRejected      *int                      `json:"jar_rejected_api24_and_25,omitempty"`
	References          *ReferenceCoverage        `json:"reference_coverage,omitempty"`
	CatalogMatchedAt    string                    `json:"catalog_matched_at,omitempty"`
	LatestIndicatorDate string                    `json:"latest_indicator_date,omitempty"`
	CatalogReviewDate   string                    `json:"catalog_review_date,omitempty"`
	CatalogCollections  int                       `json:"catalog_collections,omitempty"`
	ClamAVTiming        string                    `json:"clamav_timing,omitempty"`
	ID                  string                    `json:"id"`
	Status              string                    `json:"status"`
	Reason              string                    `json:"reason"`
	ReasonCode          string                    `json:"reason_code,omitempty"`
	Tool                string                    `json:"tool"`
	Artifact            string                    `json:"artifact,omitempty"`
	ArtifactSHA256      string                    `json:"artifact_sha256,omitempty"`
	Started             *time.Time                `json:"started,omitempty"`
	Finished            *time.Time                `json:"finished,omitempty"`
	Comparison          *RecordComparison         `json:"record_comparison,omitempty"`
	Storage             *StorageSpace             `json:"storage_space,omitempty"`
	IndicatorDate       string                    `json:"indicator_date,omitempty"`
	IOC                 *IOCCoverage              `json:"ioc_coverage,omitempty"`
	Scanner             *ScannerCoverage          `json:"scanner_coverage,omitempty"`
	AndroidQFPaths      *AndroidQFPathCoverage    `json:"androidqf_path_coverage,omitempty"`
	AndroidQFPackages   *AndroidQFPackageCoverage `json:"androidqf_package_coverage,omitempty"`
	DiskImageFiles      *DiskImageFileCoverage    `json:"disk_image_file_coverage,omitempty"`
}

// DiskImageFileCoverage describes the readable portion offered to file scanners.
type DiskImageFileCoverage struct {
	Files           int `json:"files"`
	ReadableRegions int `json:"readable_regions"`
	Regions         int `json:"regions"`
}

type AndroidQFPathCoverage struct {
	Paths       int `json:"paths"`
	Listed      int `json:"listed"`
	Empty       int `json:"empty"`
	Absent      int `json:"absent"`
	Partial     int `json:"partial"`
	Unavailable int `json:"unavailable"`
}

type AndroidQFPackageCoverage struct {
	OwnerOnly             bool `json:"owner_only,omitempty"`
	MissingPaths          int  `json:"missing_paths"`
	MissingClassification int  `json:"missing_classification"`
	OutsideInstalled      int  `json:"outside_installed"`
	Fallback              bool `json:"fallback"`
}

// HistoricalJARCoverage records a separate contextual check under API 23.
type HistoricalJARCoverage struct {
	APKs     int `json:"apks"`
	Patterns int `json:"patterns"`
	Matches  int `json:"matches"`
}

// IOCCoverage separates syntax support from the inputs available in this check.
type IOCCoverage struct {
	Historical  *HistoricalJARCoverage  `json:"api23_only,omitempty"`
	Supported   int                     `json:"supported"`
	Unsupported int                     `json:"unsupported"`
	Inactive    int                     `json:"inactive"`
	Incomplete  int                     `json:"incomplete"`
	Types       map[string]PatternCount `json:"types"`
}
type PatternCount struct {
	Supported  int `json:"supported"`
	Incomplete int `json:"incomplete"`
}

// ScannerCoverage counts eligible files using each engine's terminal outcomes.
type ScannerCoverage struct {
	MemberInputs       int `json:"member_inputs,omitempty"`
	MemberCompleted    int `json:"member_completed,omitempty"`
	ArchivesChecked    int `json:"archives_checked,omitempty"`
	ArchivesConsistent int `json:"archives_consistent,omitempty"`
	VerifiedMembers    int `json:"verified_members,omitempty"`
	Eligible           int `json:"eligible"`
	Completed          int `json:"completed"`
	Limited            int `json:"limited"`
	Unprocessed        int `json:"unprocessed"`
}

type StorageSpace struct {
	RequiredBytes  uint64 `json:"required_bytes"`
	AvailableBytes uint64 `json:"available_bytes"`
}

// RecordComparison totals describe eligible original records and parsed engine rows.
type RecordComparison struct {
	OriginalCandidates      int `json:"original_candidates"`
	EngineRows              int `json:"engine_rows"`
	VerifiedRows            int `json:"verified_rows"`
	UnverifiableSourceLines int `json:"unverifiable_source_lines"`
}

// Acquisition records how a new case requested access and its expected side effects.
type Acquisition struct {
	Method          string      `json:"method"`
	ReadOnlyConsent bool        `json:"read_only_consent,omitempty"`
	APKConsent      bool        `json:"apk_consent,omitempty"`
	ExtendedConsent bool        `json:"extended_consent,omitempty"`
	SideEffects     string      `json:"side_effects"`
	Saved           *SavedInput `json:"saved,omitempty"`
}

// SavedInput records preservation of a host-side source, independently of analysis.
type SavedInput struct {
	Format         string             `json:"format"`
	OwnerConsent   bool               `json:"owner_consent"`
	Inventory      string             `json:"inventory,omitempty"`
	PreservedFiles int                `json:"preserved_files"`
	PreservedBytes int64              `json:"preserved_bytes"`
	ArchiveBytes   *int64             `json:"archive_bytes,omitempty"`
	ArchiveEntries *int               `json:"archive_entries,omitempty"`
	OriginalSHA256 string             `json:"original_sha256,omitempty"`
	Complete       bool               `json:"complete"`
	ArchiveScope   *SavedArchiveScope `json:"archive_scope,omitempty"`
}

// SavedArchiveScope describes the extraction step for a large archive. The
// individual engine checks record subsequent analysis coverage.
type SavedArchiveScope struct {
	Ready bool               `json:"ready"`
	Files []SavedArchiveFile `json:"files"`
}

type SavedArchiveFile struct {
	Path       string `json:"path"`
	Preserved  bool   `json:"preserved"`
	SkipReason string `json:"skip_reason,omitempty"`
}

// Finding is an evidence-linked observation, never a proof of infection.
type Finding struct {
	ID         string             `json:"id"`
	Severity   string             `json:"severity"`
	Title      string             `json:"title"`
	Detail     string             `json:"detail"`
	Artifact   string             `json:"artifact"`
	Assessment *FindingAssessment `json:"assessment,omitempty"`
}

const (
	ConfirmedIndicatorMatch       = "CONFIRMED_INDICATOR_MATCH"
	UncorroboratedAnomaly         = "UNCORROBORATED_ANOMALY"
	FindingInconclusive           = "INCONCLUSIVE"
	AccessibilityPackageReference = "ANDROID_ACCESSIBILITY_PACKAGE_REFERENCE"
)

// FindingCorroboration links a related observation to a distinct preserved original.
type FindingCorroboration struct {
	Relation         string     `json:"relation"`
	Artifact         string     `json:"artifact"`
	ArtifactSHA256   string     `json:"artifact_sha256"`
	AnalysisArtifact string     `json:"analysis_artifact"`
	AcquiredAt       *time.Time `json:"acquired_at,omitempty"`
}

// FindingAssessment records how Core interpreted a finding and bound it to case evidence.
type FindingAssessment struct {
	Classification      string                  `json:"classification"`
	Match               string                  `json:"match"`
	Tool                string                  `json:"tool"`
	Source              string                  `json:"source,omitempty"`
	SourceVersion       string                  `json:"source_version,omitempty"`
	AnalysisArtifact    string                  `json:"analysis_artifact"`
	ProvenanceArtifact  string                  `json:"provenance_artifact,omitempty"`
	ArtifactSHA256      string                  `json:"artifact_sha256,omitempty"`
	AnalyzedAt          time.Time               `json:"analyzed_at"`
	AcquiredAt          *time.Time              `json:"acquired_at,omitempty"`
	ConfidenceRationale string                  `json:"confidence_rationale"`
	FalsePositive       string                  `json:"false_positive"`
	NextStep            string                  `json:"next_step"`
	Corroboration       *FindingCorroboration   `json:"corroboration,omitempty"`
	OutputReference     *FindingOutputReference `json:"output_reference,omitempty"`
}

// FindingOutputReference identifies the preserved engine event behind an observation.
type FindingOutputReference struct {
	SourcePath string     `json:"source_path"`
	SourceLine int        `json:"source_line,omitempty"`
	ResultFile string     `json:"result_file"`
	ResultRow  int        `json:"result_row"`
	AlertRow   int        `json:"alert_row"`
	ReportedAt *time.Time `json:"reported_at,omitempty"`
}

// Report explicitly retains missing checks and environment limitations.
type Report struct {
	Schema           int               `json:"schema"`
	Version          string            `json:"version"`
	CaseID           string            `json:"case_id"`
	Started          time.Time         `json:"started"`
	Finished         time.Time         `json:"finished"`
	Device           map[string]string `json:"device"`
	Host             map[string]any    `json:"host"`
	Acquisition      *Acquisition      `json:"acquisition,omitempty"`
	Checks           []Check           `json:"checks"`
	Findings         []Finding         `json:"findings"`
	FindingCoverage  *FindingCoverage  `json:"finding_coverage,omitempty"`
	Conclusion       string            `json:"conclusion"`
	HighRisk         bool              `json:"high_risk"`
	Limitations      []string          `json:"limitations"`
	findingBytes     int
	findingsMeasured bool
}

// These limits travel with every signed report, including partial imports and replays.
var assessmentLimits = [...]string{
	"ALPHA / NOT FOR PRODUCTION. A negative scan does not prove a phone is safe. No tool or test suite detects all spyware.",
	"Public indicators can be incomplete or outdated. Review findings and skipped checks separately, including when the conclusion is inconclusive.",
	"Android and iOS permissions limit access to the filesystem. Encrypted or unsupported content may be preserved without analysis. Firmware, baseband and boot integrity may remain unverified.",
	"A compromised phone can falsify diagnostic data. A compromised computer can alter the results. WSL 2 cannot establish trust independently of Windows. Local monitoring cannot verify the kernel or hypervisor.",
	"If you face a personal safety risk, seek specialist help using a separate trusted device before acting on this report.",
}

// Finalize refuses a complete assessment while any mandatory check is missing.
func (r *Report) Finalize() {
	for _, limit := range assessmentLimits {
		if !slices.Contains(r.Limitations, limit) {
			r.Limitations = append(r.Limitations, limit)
		}
	}
	r.Finished = time.Now().UTC()
	r.Conclusion = "INCONCLUSIVE"
	if r.FindingCoverage != nil && (r.FindingCoverage.Omitted > 0 || r.FindingCoverage.SourceIntegrity != "COMPLETED") {
		r.recordFindingCoverageCheck()
		return
	}
	if len(r.Checks) == 0 {
		return
	}
	seen := make(map[string]bool, len(r.Checks))
	for _, c := range r.Checks {
		if c.ID == "" || seen[c.ID] {
			return
		}
		seen[c.ID] = true
		if !c.CoverageComplete() {
			return
		}
		if c.Status != "COMPLETED" {
			return
		}
	}
	if r.Host["trust"] != "TRUSTED" {
		return
	}
	for _, f := range r.Findings {
		if f.Assessment != nil && f.Assessment.Classification == FindingInconclusive {
			return
		}
	}
	r.Conclusion = "NO_KNOWN_INDICATORS_WITHIN_SCOPE"
	if len(r.Findings) > 0 {
		r.Conclusion = "REVIEW_REQUIRED"
	}
}

// CoverageComplete rejects contradictory counters even when a check claims completion.
// Reports predating the counters retain the original status.
func (c Check) CoverageComplete() bool {
	if ic := c.IOC; ic != nil && (ic.Supported <= 0 || ic.Incomplete != 0 || ic.Unsupported != 0) {
		return false
	}
	if sc := c.Scanner; sc != nil && (sc.Eligible <= 0 || sc.Completed != sc.Eligible || sc.Limited != 0 || sc.Unprocessed != 0) {
		return false
	}
	return true
}
