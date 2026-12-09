//go:build !linux

package traffic

import "errors"

func ClearConntrackMarks() (updated, stale int, err error) {
	return 0, 0, errors.New("conntrack mark updates require Linux ctnetlink")
}

func EnableConntrackAccounting() error {
	return errors.New("conntrack accounting requires Linux procfs")
}
