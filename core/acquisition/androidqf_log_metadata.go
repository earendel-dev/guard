package acquisition

import (
	"archive/tar"
	"archive/zip"
	"strings"
	"time"
)

const zipLogTimeLayout = "2006-01-02T15:04:05"

// AndroidQFLogPath follows the enrolled MVT module's two log path patterns.
func AndroidQFLogPath(name string) bool {
	return strings.Contains("/"+name, "/logs/")
}

// AndroidQFLogTime is the source timestamp used by the MVT log-time module.
// For ZIP input the calendar fields are kept in a UTC proxy without assigning
// the ZIP's timezone. A zero time means unavailable.
func (file ImportedFile) AndroidQFLogTime() time.Time {
	layout, source := time.RFC3339Nano, file.Modified
	if file.ZIPLogTime != "" {
		layout, source = zipLogTimeLayout, file.ZIPLogTime
	}
	modified, err := time.Parse(layout, source)
	if err != nil || modified.UTC().Year() < 1980 || modified.UTC().Year() > 2107 {
		return time.Time{}
	}
	return modified.UTC()
}

// AndroidQFTarHeader supplies the original time for saved log files.
func (file ImportedFile) AndroidQFTarHeader() *tar.Header {
	return file.tarHeader(true)
}

func (file ImportedFile) tarHeader(androidqf bool) *tar.Header {
	header := &tar.Header{Name: file.Path, Mode: 0600, Size: file.Size, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
	if androidqf && AndroidQFLogPath(file.Path) {
		header.ModTime = file.AndroidQFLogTime()
	}
	return header
}

func zipLogTime(file *zip.File) string {
	// MVT uses zipfile.ZipInfo.date_time, which reads the DOS time fields
	// from the central directory. The extended time can describe a different instant.
	day, month := int(file.ModifiedDate&31), time.Month((file.ModifiedDate>>5)&15)
	year := 1980 + int(file.ModifiedDate>>9)
	hour, minute, second := int(file.ModifiedTime>>11), int((file.ModifiedTime>>5)&63), int(file.ModifiedTime&31)*2
	stamp := time.Date(year, month, day, hour, minute, second, 0, time.UTC)
	if stamp.Day() != day || stamp.Month() != month || stamp.Hour() != hour || stamp.Minute() != minute || stamp.Second() != second {
		return "UNAVAILABLE"
	}
	return stamp.Format(zipLogTimeLayout)
}
