package investigation

import (
	"encoding/json"
	"errors"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

// preserveWorkerFailure keeps bounded module diagnostics in the encrypted case only.
func preserveWorkerFailure(v *vault.Vault, name string, cause error) error {
	record := map[string]any{"status": "FAILED", "reason": cause.Error()}
	var execution *modules.ExecutionError
	if errors.As(cause, &execution) {
		record["worker"] = execution.Kind
		record["output"] = string(execution.Output)
	}
	data, e := json.Marshal(record)
	if e != nil {
		return e
	}
	return v.Put(name, data)
}
