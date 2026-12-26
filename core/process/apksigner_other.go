//go:build !linux || !amd64

package process

import "context"

func APKV1(context.Context, SandboxConfig, string, []byte) string { return "NOT_RUN" }

func APKSignerPins(string) [][2]string { return nil }

func APKV1Details(context.Context, SandboxConfig, string, []byte, *[]LegacyLeaf) string {
	return "NOT_RUN"
}

func APKV1Historical(context.Context, SandboxConfig, string, []byte, *[]LegacyLeaf) string {
	return "NOT_RUN"
}

func APKV1Nougat(context.Context, SandboxConfig, string, []byte) (string, string) {
	return "NOT_RUN", "NOT_RUN"
}

func APKV1API30(context.Context, SandboxConfig, string, []byte, *[]LegacyLeaf) string {
	return "NOT_RUN"
}
