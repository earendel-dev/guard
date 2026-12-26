//go:build !linux

package vault

import (
	"context"
	"errors"
)

func saveCaseCopy(context.Context, string, string, string, string) (CaseCopyReceipt, error) {
	return CaseCopyReceipt{Schema: 1, Status: "INCOMPLETE"}, errors.New("verified case/key copy currently requires Linux")
}
func verifyCaseCopy(context.Context, string, string) (CaseCopyReceipt, error) {
	return CaseCopyReceipt{Schema: 1, Status: "INCOMPLETE"}, errors.New("verified case/key copy currently requires Linux")
}
