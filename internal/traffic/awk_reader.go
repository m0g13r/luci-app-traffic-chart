package traffic

import (
	"bufio"
	"io"
	"strings"
)

// forEachAWKLine reads records with the same newline boundary as awk getline.
// Unlike bufio.Scanner it has no fixed token-size limit. It removes only the
// terminating LF; a preceding CR remains part of the record, as it does for
// the original shell/AWK readers.
func forEachAWKLine(source io.Reader, visit func(string)) error {
	reader := bufio.NewReader(source)
	for {
		record, err := reader.ReadString('\n')
		if len(record) != 0 {
			visit(strings.TrimSuffix(record, "\n"))
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// awkSplitSpaceRegex mirrors awk's split(line, f, /[[:space:]]+/) for a single
// record: runs of ASCII isspace bytes (space, \t, \n, \v, \f, \r) separate
// fields; a leading or trailing run produces an empty first or last field.
// An empty record yields no fields.
func awkSplitSpaceRegex(line string) []string {
	if line == "" {
		return nil
	}
	isSpace := func(c byte) bool {
		return c == ' ' || (c >= '\t' && c <= '\r')
	}
	var out []string
	start := 0
	i := 0
	for i < len(line) {
		if !isSpace(line[i]) {
			i++
			continue
		}
		j := i
		for j < len(line) && isSpace(line[j]) {
			j++
		}
		out = append(out, line[start:i])
		start = j
		i = j
	}
	out = append(out, line[start:])
	return out
}
