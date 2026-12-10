package templates

import "time"

// formatRecordTimestamp renders an entry's creation or modification time
// (Unix seconds). A missing value reads "Unknown": the directory did not
// return the attribute, which says nothing about whether the event
// happened. Users, groups and computers share it so the same gap reads
// the same everywhere.
func formatRecordTimestamp(t int64) string {
	if t <= 0 {
		return "Unknown"
	}

	return time.Unix(t, 0).Format("2006-01-02 15:04:05")
}
