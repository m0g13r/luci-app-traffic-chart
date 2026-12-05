package traffic

import (
	"fmt"
	"strings"
	"testing"
)

func TestFastHistoryRowShapeMatchesLegacyValidator(t *testing.T) {
	valid := `{"t":1800000000,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`
	rows := []string{
		valid,
		`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{"app":[1,2]},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`,
		`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{"app name":[1,2,[["host",3,4]]]},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`,
		`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{},"d":{"aa:bb":[1,2,"Phone",[["app",3,4,"Application"]]]},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`,
		`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{},"d":{"aa:bb":[1,2,[["app",3,4]]]},"h":{"host name":[3,4,[["device",5,6]]]},"sh":{"rx":[7,8,9],"tx":[10,11,12]}}`,
		// encoding/json's map decoder has last-key-wins behavior for nested
		// duplicate keys; the optimized validator deliberately falls back.
		`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{"app":[0,0],"app":[1,2]},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`,
		strings.Replace(valid, `"t":1800000000`, `"t":01800000000`, 1),
		strings.Replace(valid, `"dt":300`, `"dt":0`, 1),
		strings.Replace(valid, `"a":{}`, `"a":{"app":[1,2,[]]}`, 1),
		strings.Replace(valid, `"sh":{"rx"`, `"sh":{"tx"`, 1),
		strings.Replace(valid, `,"dt":`, `, "dt":`, 1),
		strings.Replace(valid, `"t":1800000000`, `"t":18446744073709551616`, 1),
	}
	for i, row := range rows {
		got := validHistoryRowShape([]byte(row))
		want := validHistoryRowShapeLegacy([]byte(row))
		if got != want {
			t.Errorf("row %d: optimized validator=%v, legacy validator=%v\n%s", i, got, want, row)
		}
	}
}

func historyValidationBenchmarkRow() []byte {
	var app strings.Builder
	app.WriteByte('{')
	for i := 0; i < 120; i++ {
		if i > 0 {
			app.WriteByte(',')
		}
		fmt.Fprintf(&app, `"app-%03d":[%d,%d]`, i, i+1, i+2)
	}
	app.WriteByte('}')
	var devices strings.Builder
	devices.WriteByte('{')
	for i := 0; i < 24; i++ {
		if i > 0 {
			devices.WriteByte(',')
		}
		fmt.Fprintf(&devices, `"dev-%03d":[%d,%d,"Device %03d"]`, i, i+1, i+2, i)
	}
	devices.WriteByte('}')
	var hosts strings.Builder
	hosts.WriteByte('{')
	for i := 0; i < 160; i++ {
		if i > 0 {
			hosts.WriteByte(',')
		}
		fmt.Fprintf(&hosts, `"host-%03d.example":[%d,%d]`, i, i+1, i+2)
	}
	hosts.WriteByte('}')
	return []byte(fmt.Sprintf(`{"t":1800000000,"dt":300,"in":1,"out":2,"a":%s,"d":%s,"h":%s,"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`, app.String(), devices.String(), hosts.String()))
}

func BenchmarkHistoryRowShapeFast(b *testing.B) {
	row := historyValidationBenchmarkRow()
	b.ReportAllocs()
	b.SetBytes(int64(len(row)))
	for i := 0; i < b.N; i++ {
		if !validHistoryRowShape(row) {
			b.Fatal("valid benchmark row rejected")
		}
	}
}

func BenchmarkHistoryRowShapeLegacy(b *testing.B) {
	row := historyValidationBenchmarkRow()
	b.ReportAllocs()
	b.SetBytes(int64(len(row)))
	for i := 0; i < b.N; i++ {
		if !validHistoryRowShapeLegacy(row) {
			b.Fatal("valid benchmark row rejected")
		}
	}
}
