package db

import "testing"

func TestWithDSNDefaults(t *testing.T) {
	cases := map[string]string{
		"u:p@tcp(h:3306)/d?parseTime=true":                  "u:p@tcp(h:3306)/d?parseTime=true&clientFoundRows=true&timeTruncate=1s",
		"u:p@tcp(h:3306)/d":                                 "u:p@tcp(h:3306)/d?clientFoundRows=true&timeTruncate=1s",
		"u:p@tcp(h:3306)/d?clientFoundRows=false":           "u:p@tcp(h:3306)/d?clientFoundRows=false&timeTruncate=1s",
		"u:p@tcp(h:3306)/d?timeTruncate=1ms&parseTime=true": "u:p@tcp(h:3306)/d?timeTruncate=1ms&parseTime=true&clientFoundRows=true",
	}
	for in, want := range cases {
		if got := withDSNDefaults(in); got != want {
			t.Errorf("withDSNDefaults(%q) = %q, want %q", in, got, want)
		}
	}
}
