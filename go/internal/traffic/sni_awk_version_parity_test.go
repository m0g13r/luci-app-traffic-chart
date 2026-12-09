package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestSNIMapVersionReadMatchesSingleBusyBoxAWKGetline(t *testing.T) {
	cases := []struct {
		name        string
		content     string
		want        string
		wantPresent bool
	}{
		{name: "ordinary", content: "generation-1\nignored-second-line\n", want: "generation-1", wantPresent: true},
		{name: "leading-and-trailing-spaces", content: " generation-1 \n", want: " generation-1 ", wantPresent: true},
		{name: "empty-first-record", content: "\ngeneration-1\n", want: "", wantPresent: true},
		{name: "crlf-retains-carriage-return", content: "generation-1\r\n", want: "generation-1\r", wantPresent: true},
		{name: "no-final-newline", content: " generation-2 ", want: " generation-2 ", wantPresent: true},
		{name: "empty-file", content: "", want: ""},
		{name: "whitespace-record", content: " \t\nnext\n", want: " \t", wantPresent: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sni.map.ver")
			if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			got, present := readAWKMapVersion(path)
			if present != tc.wantPresent || got != tc.want {
				t.Fatalf("readAWKMapVersion()=(%q,%v), want (%q,%v)", got, present, tc.want, tc.wantPresent)
			}
			awk := fmt.Sprintf(`BEGIN { v = ""; rc = (getline v < %s); close(%s); printf "%%d[%%s]\n", rc, v }`, awkString(path), awkString(path))
			lines := runBusyBoxAWK(t, awk)
			wantStatus := 1
			if tc.content == "" {
				wantStatus = 0
			}
			wantLine := fmt.Sprintf("%d[%s]", wantStatus, tc.want)
			if len(lines) != 1 || lines[0] != wantLine {
				t.Fatalf("BusyBox getline=%v, want %q", lines, wantLine)
			}
		})
	}
}
