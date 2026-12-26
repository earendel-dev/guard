package reporting

import (
	"fmt"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/model"
)

var aiChecks = []string{
	"database-health", "mvt-ioc-freshness", "androidqf-ioc-database-health", "samsung-ioc-database-health",
	"mvt", "spyware-ioc", "yara", "yara-x", "clamav", "package-signatures",
	"apk-acquisition", "apk-package-coverage", "apk-dex-coverage",
	"apk-large-yara", "apk-large-yara-x", "apk-large-clamav",
	"import-large-yara", "import-large-yara-x", "import-large-clamav",
	"disk-image-bytes-yara", "disk-image-bytes-yara-x", "disk-image-bytes-clamav",
	"disk-image-files-yara", "disk-image-files-yara-x", "disk-image-files-clamav",
	"disk-image-files-large-yara", "disk-image-files-large-yara-x", "disk-image-files-large-clamav",
	"disk-image-files-apk-signatures", "disk-image-files-dex-derivation", "disk-image-files-apk-dex-ioc", "disk-image-files-ioc-database-health",
	"disk-image-files-dex-yara", "disk-image-files-dex-yara-x", "disk-image-files-dex-clamav",
	"androidqf-import", "source-acquisition-hashes", "source-acquisition-status", "androidqf-parser-coverage", "androidqf-mvt-input",
	"androidqf-apk-signatures", "androidqf-dex-derivation", "androidqf-apk-dex-ioc",
	"androidqf-dex-yara", "androidqf-dex-yara-x", "androidqf-dex-clamav",
	"samsung-backup-import", "samsung-apk-signatures", "samsung-dex-derivation",
	"samsung-apk-dex-ioc", "samsung-dex-yara", "samsung-dex-yara-x", "samsung-dex-clamav",
	"bugreport-import", "intrusion-logs-import", "intrusion-log-coverage", "intrusion-network-timeline",
	"ios-backup-import", "ios-filesystem-import", "ios-backup-metadata", "ios-backup-decryption", "ios-mvt-decryption-receipt", "ios-mvt-browser-coverage",
	"ios-diagnostic-inventory", "ios-diagnostic-crash-metadata", "ios-diagnostic-crash-body", "runtime-file-integrity",
}

// AISummary emits only fixed vocabulary and aggregate counts. Evidence text is
// never passed through a redaction filter or copied into the shareable report.
func AISummary(report model.Report) string {
	var out strings.Builder
	out.WriteString("Guard analysis summary (text format 1)\n")
	conclusion := "INCONCLUSIVE"
	switch report.Conclusion {
	case "NO_KNOWN_INDICATORS_WITHIN_SCOPE", "REVIEW_REQUIRED":
		conclusion = report.Conclusion
	}
	fmt.Fprintf(&out, "Conclusion: %s\n", conclusion)
	counts := map[string]int{}
	processSnapshot := false
	for _, finding := range report.Findings {
		processSnapshot = processSnapshot || finding.Artifact == "processes.txt"
		class := "UNCLASSIFIED"
		if finding.Assessment != nil {
			switch finding.Assessment.Classification {
			case model.ConfirmedIndicatorMatch, model.UncorroboratedAnomaly, model.FindingInconclusive:
				class = finding.Assessment.Classification
			}
		}
		counts[class]++
	}
	fmt.Fprintf(&out, "Included observations: %d\n", len(report.Findings))
	for _, class := range []string{model.ConfirmedIndicatorMatch, model.UncorroboratedAnomaly, model.FindingInconclusive, "UNCLASSIFIED"} {
		fmt.Fprintf(&out, "  %s: %d\n", class, counts[class])
	}
	if processSnapshot {
		out.WriteString("Android process names can also identify legitimate system services. A name alone cannot identify an executable or establish infection. Review the platform and independent evidence.\n")
	}
	if report.FindingCoverage != nil && report.FindingCoverage.Omitted >= 0 {
		fmt.Fprintf(&out, "Omitted observations: %d\n", report.FindingCoverage.Omitted)
	} else {
		out.WriteString("Omitted observations: NOT_RECORDED\n")
	}
	out.WriteString("\nCheck coverage\n")
	for _, id := range aiChecks {
		state, count := "NOT_RECORDED", 0
		var files *model.ScannerCoverage
		timing := "NOT_RECORDED"
		for _, check := range report.Checks {
			if check.ID != id {
				continue
			}
			count++
			files = check.Scanner
			if check.ClamAVTiming == "EXTENDED" || check.ClamAVTiming == "STANDARD" {
				timing = check.ClamAVTiming
			}
			switch check.Status {
			case "COMPLETED", "PARTIAL", "NOT_RUN", "BLOCKED", "FAILED", "NOT_AVAILABLE", "NOT_SUPPORTED", "INCONCLUSIVE":
				state = check.Status
				if state == "COMPLETED" && !check.CoverageComplete() {
					state = "INCONCLUSIVE"
				}
			default:
				state = "UNKNOWN"
			}
		}
		if count > 1 {
			state = "INCONCLUSIVE"
		}
		fmt.Fprintf(&out, "- %s: %s\n", id, state)
		if count == 1 && (id == "clamav" || strings.HasSuffix(id, "-clamav")) && (state == "COMPLETED" || state == "PARTIAL") {
			fmt.Fprintf(&out, "  ClamAV timing: %s\n", timing)
		}
		if count == 1 && files != nil && files.Eligible >= 0 && files.Completed >= 0 && files.Limited >= 0 && files.Unprocessed >= 0 && files.Completed <= files.Eligible && files.Limited <= files.Eligible-files.Completed && files.Unprocessed == files.Eligible-files.Completed-files.Limited {
			fmt.Fprintf(&out, "  Files: %d completed, %d limited, %d unprocessed of %d eligible\n", files.Completed, files.Limited, files.Unprocessed, files.Eligible)
			if strings.HasSuffix(id, "clamav") && files.ArchivesChecked > 0 && files.ArchivesChecked <= files.Limited && files.ArchivesConsistent >= 0 && files.ArchivesConsistent <= files.ArchivesChecked && files.VerifiedMembers >= files.ArchivesConsistent {
				fmt.Fprintf(&out, "  Independent ZIP checks passed for %d of %d APKs with ClamAV timeouts. %d entries verified. Scanner coverage remains partial.\n", files.ArchivesConsistent, files.ArchivesChecked, files.VerifiedMembers)
			}
		}
	}
	for _, check := range report.Checks {
		switch check.ID {
		case "spyware-ioc", "androidqf-apk-dex-ioc", "samsung-apk-dex-ioc", "disk-image-files-apk-dex-ioc":
			if c := check.IOC; c != nil && c.Supported >= 0 && c.Incomplete >= 0 && c.Incomplete <= c.Supported && c.Unsupported >= 0 && c.Inactive >= 0 {
				fmt.Fprintf(&out, "%s: %d rules with available inputs, %d incomplete, %d unsupported, %d inactive\n", check.ID, c.Supported-c.Incomplete, c.Incomplete, c.Unsupported, c.Inactive)
				if jar := c.Historical; jar != nil && jar.APKs > 0 && jar.APKs <= 8192 && jar.Patterns >= 0 && jar.Patterns <= c.Supported && jar.Matches >= 0 && jar.Matches <= 10000 {
					fmt.Fprintf(&out, "  Separate API 23 JAR comparison covered %d rules for %d APKs with %d contextual matches. The missing v2 blocks remain unresolved.\n", jar.Patterns, jar.APKs, jar.Matches)
				}
				for _, kind := range []string{"domain-name:value", "ipv4-addr:value", "url:value", "app:id", "android-app:package_name", "android-property:name", "process:name", "file:name", "file:path", "email-addr:value", "file:hashes.sha256", "app:cert.sha256", "app:cert.sha1", "app:cert.md5", "configuration-profile:id"} {
					if n, ok := c.Types[kind]; ok && n.Supported > 0 && n.Incomplete >= 0 && n.Incomplete <= n.Supported {
						fmt.Fprintf(&out, "  %s: %d available, %d incomplete\n", kind, n.Supported-n.Incomplete, n.Incomplete)
					}
				}
			}
		case "database-health", "mvt-ioc-freshness", "androidqf-ioc-database-health", "samsung-ioc-database-health", "disk-image-files-ioc-database-health":
			switch check.ReasonCode {
			case "AGING", "STALE", "EXPIRED", "CURRENT":
				fmt.Fprintf(&out, "%s freshness: %s\n", check.ID, check.ReasonCode)
				if date, err := time.Parse(time.DateOnly, check.IndicatorDate); err == nil && !date.IsZero() {
					latest, e1 := time.Parse(time.DateOnly, check.LatestIndicatorDate)
					reviewed, e2 := time.Parse(time.DateOnly, check.CatalogReviewDate)
					if check.CatalogCollections > 0 && check.CatalogCollections <= 32 && e1 == nil && e2 == nil && !latest.Before(date) && !reviewed.Before(latest) {
						fmt.Fprintf(&out, "  Collection updates (UTC) from %s to %s across %d collections. Catalog reviewed %s. Age uses oldest update.\n", date.Format(time.DateOnly), latest.Format(time.DateOnly), check.CatalogCollections, reviewed.Format(time.DateOnly))
						if matched, e := time.Parse(time.RFC3339, check.CatalogMatchedAt); e == nil && !matched.Before(reviewed) {
							fmt.Fprintf(&out, "  Local maintenance reported that the collections and index matched upstream at %s. This check does not renew the indicators.\n", matched.UTC().Format(time.RFC3339))
						}
					} else {
						fmt.Fprintf(&out, "  Indicator source date (UTC): %s\n", date.Format(time.DateOnly))
					}
				}
			}
		case "package-signatures", "androidqf-apk-signatures", "samsung-apk-signatures", "disk-image-files-apk-signatures":
			if check.ReasonCode == "APK_V2_DECLARATION_MISMATCH" {
				out.WriteString("An APK declares a missing v2 signature. Seek independent verification. This alone cannot establish tampering.\n")
			}
		}
	}
	out.WriteString("\nInterpretation: The checks cover the recorded acquisition only. An indicator match does not establish infection. Missing or partial checks leave gaps. No result proves a phone is safe. If at risk, seek specialist help from a separate trusted device before sharing any data.\n")
	return out.String()
}
