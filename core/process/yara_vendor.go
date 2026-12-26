package process

const YaraReviewedVersion = "4.6.0"
const YaraReviewedSHA256 = "9b43741bd8e9889ec08512838b8b11bf59477392656fd2a98f7e76495055f761"

// YaraScannerPath retains the distribution default for existing profiles.
func YaraScannerPath(reviewed string) string {
	if reviewed == "" {
		return "/usr/bin/yara"
	}
	return reviewed
}
