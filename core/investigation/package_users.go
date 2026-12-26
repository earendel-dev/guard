package investigation

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const androidUIDRange = 100000
const maxPackageUserRows = 8192

type packageUserState struct {
	ID        uint32 `json:"user_id"`
	Line      int    `json:"line"`
	Installed string `json:"installed_status"`
}

type packageUserComparison struct {
	UID      uint32 `json:"uid"`
	UserID   uint32 `json:"user_id"`
	Status   string `json:"status"`
	DumpLine int    `json:"dump_user_line,omitempty"`
}

func androidNumericID(text string) (uint32, bool) {
	if len(text) == 0 || len(text) > 10 || len(text) > 1 && text[0] == '0' {
		return 0, false
	}
	id, err := strconv.ParseUint(text, 10, 31)
	return uint32(id), err == nil
}

func (r *installSourceRecord) readUIDs(value string) {
	if r.UIDStatus != "" {
		r.UIDStatus, r.UIDs = "AMBIGUOUS", nil
		return
	}
	var uids []uint32
	for field := range strings.SplitSeq(value, ",") {
		uid, ok := androidNumericID(field)
		if !ok || len(uids) == 128 {
			r.UIDStatus = "INVALID"
			return
		}
		uids = append(uids, uid)
	}
	slices.Sort(uids)
	if len(slices.Compact(uids)) != len(uids) {
		r.UIDStatus = "AMBIGUOUS"
		return
	}
	r.UIDStatus, r.UIDs = "REPORTED", uids
}

func (r *installSourceRecord) readPackageUser(field string, line int, input *installSourceInput) {
	id, values, found := strings.Cut(strings.TrimPrefix(field, "User "), ":")
	user, ok := androidNumericID(id)
	if !found || !ok || user > 0x7fffffff/androidUIDRange {
		input.InvalidUsers++
		return
	}
	if input.UserRows == maxPackageUserRows {
		input.UserLimit = true
		return
	}
	state := packageUserState{ID: user, Line: line, Installed: "MISSING"}
	if len(values) > 8192 {
		state.Installed = "INVALID"
	} else {
		for token := range strings.FieldsSeq(values) {
			value, ok := strings.CutPrefix(token, "installed=")
			if !ok {
				continue
			}
			if state.Installed != "MISSING" {
				state.Installed = "AMBIGUOUS"
				break
			}
			switch value {
			case "true":
				state.Installed = "INSTALLED"
			case "false":
				state.Installed = "UNINSTALLED"
			default:
				state.Installed = "INVALID"
			}
		}
	}
	if state.Installed != "INSTALLED" && state.Installed != "UNINSTALLED" {
		input.InvalidUsers++
	}
	r.Users = append(r.Users, state)
	input.UserRows++
}

func comparePackageUsers(list, dump []*installSourceRecord) []packageUserComparison {
	if len(list) != 1 || len(dump) != 1 || list[0].UIDStatus != "REPORTED" {
		return nil
	}
	if _, aliased := dump[0].Fields["alias"]; aliased {
		return nil
	}
	app := dump[0].Fields["app_id"]
	if app.Status != "REPORTED" {
		return nil
	}
	appID, _ := androidNumericID(app.Value)
	states := map[uint32]packageUserState{}
	for _, user := range dump[0].Users {
		if previous, exists := states[user.ID]; exists {
			user.Line, user.Installed = previous.Line, "AMBIGUOUS"
		}
		states[user.ID] = user
	}
	uidCounts := map[uint32]int{}
	for _, uid := range list[0].UIDs {
		uidCounts[uid/androidUIDRange]++
	}
	rows := make([]packageUserComparison, 0, len(list[0].UIDs))
	for _, uid := range list[0].UIDs {
		user := uid / androidUIDRange
		state := states[user]
		row := packageUserComparison{UID: uid, UserID: user, DumpLine: state.Line}
		switch {
		case uidCounts[user] > 1 || state.Installed == "AMBIGUOUS":
			row.Status = "AMBIGUOUS"
		case uid%androidUIDRange != appID:
			row.Status = "APP_ID_DIFFERS"
		case state.Installed == "UNINSTALLED":
			row.Status = "INSTALL_STATE_DIFFERS"
		case state.Installed == "INSTALLED":
			row.Status = "AGREE"
		default:
			row.Status = "UNASSESSED"
		}
		rows = append(rows, row)
	}
	return rows
}

func summarizePackageUsers(inventory installSourceInventory) (string, string) {
	if inventory.List.UserLimit || inventory.Dump.UserLimit {
		return "INCONCLUSIVE", "Package user inventory exceeded its comparison limit. The original views were preserved."
	}
	counts := map[string]int{}
	var without, total int
	for _, row := range inventory.Rows {
		if len(row.Users) == 0 {
			without++
		}
		for _, user := range row.Users {
			counts[user.Status]++
			total++
		}
	}
	agree, appDiff, installedDiff := counts["AGREE"], counts["APP_ID_DIFFERS"], counts["INSTALL_STATE_DIFFERS"]
	missing := without + inventory.List.InvalidUsers + inventory.Dump.InvalidUsers + inventory.List.UnparsedRows + inventory.Dump.UnparsedRows
	status := correlationStatus(agree+appDiff+installedDiff, agree, total, missing)
	return status, fmt.Sprintf("Package manager reported %d matching user records, %d app ID differences, %d installation-state differences, %d ambiguous or unassessed UID pairs and %d packages without comparable UID evidence.",
		agree, appDiff, installedDiff, total-agree-appDiff-installedDiff, without)
}
