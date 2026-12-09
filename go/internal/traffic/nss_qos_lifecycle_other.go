//go:build !linux

package traffic

import "fmt"

func RunNSSQoSStart(args []string) error {
	return fmt.Errorf("NSS SQM lifecycle requires Linux")
}

func RunNSSQoSStop(args []string) error {
	return fmt.Errorf("NSS SQM lifecycle requires Linux")
}
