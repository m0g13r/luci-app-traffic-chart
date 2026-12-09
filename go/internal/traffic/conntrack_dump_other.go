//go:build !linux

package traffic

import "errors"

type ConntrackSnapshotReader struct{}

func NewConntrackSnapshotReader(bool) *ConntrackSnapshotReader { return &ConntrackSnapshotReader{} }
func (*ConntrackSnapshotReader) Read() ([]Flow, error) {
	return nil, errors.New("conntrack snapshots require Linux ctnetlink")
}
func (*ConntrackSnapshotReader) ReadInto([]Flow) ([]Flow, error) {
	return nil, errors.New("conntrack snapshots require Linux ctnetlink")
}
func (*ConntrackSnapshotReader) FastPathStats() (uint64, uint64, int) { return 0, 0, 0 }
func ReadConntrackSnapshot() ([]Flow, error) {
	return nil, errors.New("conntrack snapshots require Linux ctnetlink")
}
