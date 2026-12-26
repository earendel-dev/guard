package process

// LegacyLeaf records only a verified JAR signer's digests. The caller records the API policy.
type LegacyLeaf struct {
	SHA256 string `json:"sha256"`
	SHA1   string `json:"sha1"`
	MD5    string `json:"md5"`
}
