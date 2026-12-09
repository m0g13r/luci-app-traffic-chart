//go:build !linux

package traffic

import (
	"errors"
	"os"
)

func readNeighbourSnapshot(override string) ([]byte, error) {
	if override != "" {
		return os.ReadFile(override)
	}
	return nil, errors.New("kernel neighbour snapshots require Linux")
}
