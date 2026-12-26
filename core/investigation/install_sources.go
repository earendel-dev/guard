package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/policy"
	"github.com/earendel-dev/guard/core/vault"
)

const installSourceArtifact = "android.install-sources.json"
const maxInstallSourceRows = 4096

var dumpPackageHeading = regexp.MustCompile(`^Package \[([^\[\]]+)\] \([0-9a-fA-F]{1,16}\):$`)

type installSourceInput struct {
	Artifact      string     `json:"artifact,omitempty"`
	SHA256        string     `json:"sha256,omitempty"`
	CaptureStatus string     `json:"capture_status"`
	CapturedAt    *time.Time `json:"captured_at,omitempty"`
	ParseStatus   string     `json:"parse_status"`
	ParsedRows    int        `json:"parsed_rows"`
	UnparsedRows  int        `json:"unparsed_rows"`
	UserRows      int        `json:"user_rows,omitempty"`
	InvalidUsers  int        `json:"unparsed_user_rows,omitempty"`
	UserLimit     bool       `json:"user_limit_exceeded,omitempty"`
}

type installSourceField struct {
	Line   int    `json:"line"`
	Status string `json:"status"`
	Value  string `json:"value,omitempty"`
}

type installSourceRecord struct {
	Line      int                           `json:"line"`
	Fields    map[string]installSourceField `json:"fields,omitempty"`
	UIDs      []uint32                      `json:"uids,omitempty"`
	UIDStatus string                        `json:"uid_status,omitempty"`
	Users     []packageUserState            `json:"users,omitempty"`
}

type installSourceRow struct {
	Package string                  `json:"package"`
	Status  string                  `json:"status"`
	List    []*installSourceRecord  `json:"package_list,omitempty"`
	Dump    []*installSourceRecord  `json:"package_dump,omitempty"`
	Users   []packageUserComparison `json:"user_comparisons,omitempty"`
}

type installSourceInventory struct {
	Schema int                `json:"schema"`
	List   installSourceInput `json:"package_list"`
	Dump   installSourceInput `json:"package_dump"`
	Rows   []installSourceRow `json:"rows"`
}

type installSourceRecords map[string][]*installSourceRecord

func recordAndroidInstallSources(ctx context.Context, r *model.Report, v *vault.Vault, log *audit.Log, artifacts map[string]string) error {
	check := model.Check{ID: "android-install-sources", Status: "NOT_AVAILABLE", Tool: "guard-android-install-sources/1",
		Reason: "Neither completed package-manager view was available"}
	users := model.Check{ID: "android-package-user-correlation", Status: check.Status, Reason: check.Reason, Tool: "guard-android-package-users/1"}
	switch {
	case ctx.Err() != nil:
		check.Status, check.Reason = "NOT_RUN", "Installation source comparison was cancelled"
		users.Status, users.Reason = "NOT_RUN", "Android package user comparison was cancelled"
	case artifacts["packages"] != "" || artifacts["permissions"] != "":
		if err := checkpointOfflineIntegrity(ctx); err != nil {
			return err
		}
		inventory := compareAndroidInstallSources(r.Checks, artifacts)
		data, err := json.Marshal(inventory)
		if err != nil {
			return err
		}
		if err := v.Put(installSourceArtifact, data); err != nil {
			return err
		}
		check.Artifact, check.ArtifactSHA256 = installSourceArtifact, fmt.Sprintf("%x", sha256.Sum256(data))
		counts := map[string]int{}
		for _, row := range inventory.Rows {
			counts[row.Status]++
		}
		agree, differ, ambiguous := counts["AGREE"], counts["DIFFER"], counts["AMBIGUOUS"]
		check.Status = correlationStatus(agree+differ, agree, len(inventory.Rows), inventory.List.UnparsedRows+inventory.Dump.UnparsedRows)
		check.Reason = fmt.Sprintf("Package manager reported %d matching installer names, %d different names, %d ambiguous records and %d unassessed packages. See the encrypted inventory for source coverage and separate installer roles.",
			agree, differ, ambiguous, len(inventory.Rows)-agree-differ-ambiguous)
		users.Artifact, users.ArtifactSHA256 = check.Artifact, check.ArtifactSHA256
		users.Status, users.Reason = summarizePackageUsers(inventory)
	}
	r.Checks = append(r.Checks, check, users)
	if err := log.Append("analysis", check.ID, check.Status); err != nil {
		return err
	}
	return log.Append("analysis", users.ID, users.Status)
}

func compareAndroidInstallSources(checks []model.Check, artifacts map[string]string) installSourceInventory {
	inventory := installSourceInventory{Schema: 1, Rows: []installSourceRow{}}
	inventory.List = installSourceCapture(checks, "packages")
	inventory.Dump = installSourceCapture(checks, "permissions")
	listed := parseInstallSourceList(artifacts["packages"], &inventory.List)
	dumped := parseInstallSourceDump(artifacts["permissions"], &inventory.Dump)
	packages := slices.Collect(maps.Keys(listed))
	for pkg := range dumped {
		if _, ok := listed[pkg]; !ok {
			packages = append(packages, pkg)
		}
	}
	slices.Sort(packages)
	for _, pkg := range packages {
		row := installSourceRow{
			Package: pkg, List: listed[pkg], Dump: dumped[pkg], Status: compareReportedInstaller(listed[pkg], dumped[pkg]),
		}
		if !inventory.List.UserLimit && !inventory.Dump.UserLimit {
			row.Users = comparePackageUsers(row.List, row.Dump)
		}
		inventory.Rows = append(inventory.Rows, row)
	}
	return inventory
}

func installSourceCapture(checks []model.Check, id string) installSourceInput {
	for _, check := range checks {
		if check.ID == id {
			return installSourceInput{Artifact: check.Artifact, SHA256: check.ArtifactSHA256,
				CaptureStatus: check.Status, CapturedAt: check.Finished, ParseStatus: "NOT_RUN"}
		}
	}
	return installSourceInput{CaptureStatus: "NOT_AVAILABLE", ParseStatus: "NOT_RUN"}
}

func installSourceInputAvailable(text string, input *installSourceInput) bool {
	switch {
	case input.CaptureStatus != "COMPLETED" || text == "":
		return false
	case len(text) > 8<<20:
		input.ParseStatus = "LIMIT_EXCEEDED"
	case !utf8.ValidString(text) || strings.ContainsRune(text, '\x00'):
		input.ParseStatus = "UNSUPPORTED"
	case input.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(text))):
		input.ParseStatus = "DIGEST_MISMATCH"
	default:
		return true
	}
	return false
}

func parseInstallSourceList(text string, input *installSourceInput) installSourceRecords {
	if !installSourceInputAvailable(text, input) {
		return nil
	}
	records := installSourceRecords{}
	lineNumber := 0
	for line := range strings.SplitSeq(text, "\n") {
		lineNumber++
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(line) > 8192 {
			input.UnparsedRows++
			continue
		}
		fields := strings.Fields(line)
		pkg := adbListedPackage(fields[0])
		if !policy.ValidPackageID(pkg) {
			input.UnparsedRows++
			continue
		}
		if input.ParsedRows == maxInstallSourceRows {
			input.ParseStatus = "LIMIT_EXCEEDED"
			return nil
		}
		record := &installSourceRecord{Line: lineNumber}
		for _, field := range fields[1:] {
			if value, ok := strings.CutPrefix(field, "installer="); ok {
				record.addField("installer", value, lineNumber)
			}
			if value, ok := strings.CutPrefix(field, "uid:"); ok {
				record.readUIDs(value)
			}
		}
		if record.UIDStatus == "REPORTED" {
			if input.UserLimit || input.UserRows+len(record.UIDs) > maxPackageUserRows {
				input.UserLimit, record.UIDStatus, record.UIDs = true, "LIMIT_EXCEEDED", nil
			} else {
				input.UserRows += len(record.UIDs)
			}
		} else if record.UIDStatus != "" {
			input.InvalidUsers++
		}
		records[pkg] = append(records[pkg], record)
		input.ParsedRows++
	}
	return finishInstallSourceParse(records, input)
}

func parseInstallSourceDump(text string, input *installSourceInput) installSourceRecords {
	if !installSourceInputAvailable(text, input) {
		return nil
	}
	records := installSourceRecords{}
	var record *installSourceRecord
	sectionSeen, inSection := false, false
	lineNumber, packageIndent := 0, 0
	for raw := range strings.SplitSeq(text, "\n") {
		lineNumber++
		line := strings.TrimRight(raw, " \t\r")
		if line == "Packages:" {
			if sectionSeen {
				input.ParseStatus = "AMBIGUOUS_SECTION"
				return nil
			}
			sectionSeen, inSection = true, true
			continue
		}
		if !inSection || line == "" {
			continue
		}
		trimmed := strings.TrimLeft(line, " ")
		indent := len(line) - len(trimmed)
		if indent == 0 {
			inSection, record = false, nil
			continue
		}
		if indent <= 2 && strings.HasPrefix(trimmed, "Package [") {
			record = nil
			match := dumpPackageHeading.FindStringSubmatch(trimmed)
			if match == nil || !policy.ValidPackageID(match[1]) {
				input.UnparsedRows++
				continue
			}
			if input.ParsedRows == maxInstallSourceRows {
				input.ParseStatus = "LIMIT_EXCEEDED"
				return nil
			}
			record, packageIndent = &installSourceRecord{Line: lineNumber}, indent
			records[match[1]] = append(records[match[1]], record)
			input.ParsedRows++
			continue
		}
		if indent <= packageIndent {
			record = nil
		}
		if record != nil && indent == 2*packageIndent {
			if strings.HasPrefix(trimmed, "User ") {
				record.readPackageUser(trimmed, lineNumber, input)
			} else {
				record.readDumpField(trimmed, lineNumber)
			}
		}
	}
	return finishInstallSourceParse(records, input)
}

func finishInstallSourceParse(records installSourceRecords, input *installSourceInput) installSourceRecords {
	switch {
	case input.ParsedRows == 0:
		input.ParseStatus = "UNSUPPORTED"
	case input.UnparsedRows > 0:
		input.ParseStatus = "PARTIAL"
	default:
		input.ParseStatus = "PARSED"
	}
	return records
}

func (r *installSourceRecord) readDumpField(field string, line int) {
	name, value, _ := strings.Cut(field, "=")
	switch name {
	case "installerPackageName":
		r.addField("installer", value, line)
	case "initiatingPackageName":
		r.addField("initiator", value, line)
	case "originatingPackageName":
		r.addField("originator", value, line)
	case "updateOwnerPackageName":
		r.addField("update_owner", value, line)
	case "packageSource":
		r.addField("source_category", value, line)
	case "compat name":
		r.addField("alias", value, line)
	case "appId", "userId":
		r.addField("app_id", value, line)
	}
}

func (r *installSourceRecord) addField(name, value string, line int) {
	if r.Fields == nil {
		r.Fields = map[string]installSourceField{}
	}
	field := installSourceField{Line: line, Status: "INVALID"}
	if previous, exists := r.Fields[name]; exists {
		field = installSourceField{Line: previous.Line, Status: "AMBIGUOUS"}
	} else if name == "source_category" {
		switch value {
		case "0", "1", "2", "3", "4":
			field.Status, field.Value = "REPORTED", value
		}
	} else if name == "app_id" {
		if id, ok := androidNumericID(value); ok && id < androidUIDRange {
			field.Status, field.Value = "REPORTED", value
		}
	} else if value == "null" {
		field.Status = "NULL"
	} else if policy.ValidPackageID(value) {
		field.Status, field.Value = "REPORTED", value
	}
	r.Fields[name] = field
}

func compareReportedInstaller(list, dump []*installSourceRecord) string {
	if len(list) > 1 || len(dump) > 1 {
		return "AMBIGUOUS"
	}
	if len(list) == 0 || len(dump) == 0 {
		return "UNASSESSED"
	}
	left, right := list[0].Fields["installer"], dump[0].Fields["installer"]
	if _, alias := dump[0].Fields["alias"]; alias || left.Status == "AMBIGUOUS" || right.Status == "AMBIGUOUS" {
		return "AMBIGUOUS"
	}
	if left.Status != "REPORTED" || right.Status != "REPORTED" {
		return "UNASSESSED"
	}
	if left.Value == right.Value {
		return "AGREE"
	}
	return "DIFFER"
}
