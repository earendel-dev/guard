package process

import "path/filepath"

const ClamAVVendorVersion = "1.5.5"
const ClamAVVendorScannerSHA256 = "d5c88da1877829e0d80fe009156deb548ac5ff2658b2b1e999762aac855d5ccf"
const ClamAVVendorCertSHA256 = "60200e4b4b1b1b7257bb4550487aeb142034341f3300a8526e77a3134a940e9d"

type ClamAVVendorFile struct {
	Name   string
	SHA256 string
}

// ClamAVVendorFiles describes the reviewed amd64 scanner closure from the
// official Cisco Talos Debian archive. System ABI libraries are mounted
// separately by the Linux sandbox.
func ClamAVVendorFiles() []ClamAVVendorFile {
	return []ClamAVVendorFile{
		{"clamscan", ClamAVVendorScannerSHA256},
		{"libclamav.so.12", "d8bba01808d16d274f8e35bca3befa05b40c8b40b8181381a10f330a847d81f5"},
		{"libclammspack.so.0", "215371cfd585f8a8ce166352b3b64d6f212a675c66229a152688c552becb9f91"},
		{"libclamunrar.so.12", "70e373601ff8ab467a032285876d37e79ca29064a38390b737c230a3b88acb3d"},
		{"libclamunrar_iface.so.12", "6fbd76ee865b9d5ffc34393d329f762f61c2f8e89db355e2bb4b1d68c69baf74"},
	}
}

func ClamAVScannerPath(vendorRoot string) string {
	if vendorRoot == "" {
		return "/usr/bin/clamscan"
	}
	return filepath.Join(vendorRoot, "clamscan")
}
