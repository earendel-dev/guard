package acquisition

import (
	"encoding/json"
	"regexp"
	"strconv"
)

const diagnosticIPSFrameLimit = 12

var diagnosticImageUUID = regexp.MustCompile(`^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$`)

// DiagnosticIPSStack describes only the thread selected by the crash record.
type DiagnosticIPSStack struct {
	State      string               `json:"state"`
	Thread     *uint32              `json:"thread_index,omitempty"`
	Total      int                  `json:"frame_count"`
	Unresolved int                  `json:"unresolved_frames"`
	Omitted    int                  `json:"omitted_frames"`
	Frames     []DiagnosticIPSFrame `json:"frames,omitempty"`
}

type DiagnosticIPSFrame struct {
	Index  int    `json:"index"`
	Image  uint32 `json:"image_index"`
	UUID   string `json:"image_uuid"`
	Name   string `json:"image_name,omitempty"`
	Offset string `json:"image_offset"`
}

func diagnosticIPSStack(body map[string]json.RawMessage) *DiagnosticIPSStack {
	if body["faultingThread"] == nil && body["threads"] == nil && body["usedImages"] == nil {
		return nil
	}
	stack := &DiagnosticIPSStack{State: "UNAVAILABLE"}
	if body["faultingThread"] == nil || body["threads"] == nil || body["usedImages"] == nil {
		return stack
	}
	stack.State = "INVALID"
	if !diagnosticBodyPID(body["faultingThread"], &stack.Thread) {
		return stack
	}
	threads, ok := diagnosticJSONArray(body["threads"])
	if !ok || uint64(*stack.Thread) >= uint64(len(threads)) {
		return stack
	}
	thread, ok := diagnosticJSONObject(threads[*stack.Thread])
	if !ok {
		return stack
	}
	frames, ok := diagnosticJSONArray(thread["frames"])
	if !ok {
		return stack
	}
	stack.Total = len(frames)
	stack.Omitted = max(0, len(frames)-diagnosticIPSFrameLimit)
	images, ok := diagnosticJSONArray(body["usedImages"])
	if !ok {
		return stack
	}
	stack.State = "COMPLETE"
	if len(frames) == 0 {
		stack.State = "UNAVAILABLE"
	}
	for i, frame := range frames[:min(len(frames), diagnosticIPSFrameLimit)] {
		result, ok := diagnosticIPSFrame(frame, images, i)
		if !ok {
			stack.Unresolved++
			continue
		}
		stack.Frames = append(stack.Frames, result)
	}
	if stack.Omitted > 0 || stack.Unresolved > 0 {
		stack.State = "PARTIAL"
	}
	return stack
}

func diagnosticIPSFrame(raw json.RawMessage, images []json.RawMessage, index int) (DiagnosticIPSFrame, bool) {
	frame, ok := diagnosticJSONObject(raw)
	if !ok {
		return DiagnosticIPSFrame{}, false
	}
	imageIndex, err := strconv.ParseUint(string(frame["imageIndex"]), 10, 32)
	if err != nil || imageIndex >= uint64(len(images)) {
		return DiagnosticIPSFrame{}, false
	}
	offset, err := strconv.ParseUint(string(frame["imageOffset"]), 10, 64)
	if err != nil {
		return DiagnosticIPSFrame{}, false
	}
	image, ok := diagnosticJSONObject(images[imageIndex])
	if !ok {
		return DiagnosticIPSFrame{}, false
	}
	size, err := strconv.ParseUint(string(image["size"]), 10, 64)
	result := DiagnosticIPSFrame{Index: index, Image: uint32(imageIndex), Offset: strconv.FormatUint(offset, 10)}
	if err != nil || offset >= size || !diagnosticBodyText(image["uuid"], &result.UUID) || !diagnosticImageUUID.MatchString(result.UUID) {
		return DiagnosticIPSFrame{}, false
	}
	if !diagnosticBodyText(image["name"], &result.Name) || len(result.Name) > 64 {
		result.Name = ""
	}
	return result, true
}

func diagnosticJSONArray(raw json.RawMessage) ([]json.RawMessage, bool) {
	var values []json.RawMessage
	if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &values) != nil {
		return nil, false
	}
	return values, true
}
