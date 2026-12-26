package modules

import (
	"fmt"
	"github.com/earendel-dev/guard/core/process"
)

// ExecutionError retains bounded worker diagnostics for the encrypted case, never audit text.
type ExecutionError struct {
	Kind   string
	Cause  error
	Output []byte
}

// Error deliberately excludes evidence-derived output from ordinary error messages.
func (e *ExecutionError) Error() string { return fmt.Sprintf("%s worker failed: %v", e.Kind, e.Cause) }

// Unwrap preserves cancellation/exit semantics without exposing captured evidence in logs.
func (e *ExecutionError) Unwrap() error { return e.Cause }

// workerFailure copies already bounded stdout/stderr for case-owned failure preservation.
func workerFailure(kind string, result process.Result, cause error) error {
	return &ExecutionError{Kind: kind, Cause: cause, Output: append([]byte(nil), result.Output...)}
}
