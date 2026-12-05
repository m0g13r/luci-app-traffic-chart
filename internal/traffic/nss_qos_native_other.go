//go:build !linux

package traffic

import "fmt"

func RunNSSQoSModule(args []string) error {
	return fmt.Errorf("NSS IFB module loading requires Linux")
}

func RunNSSQoSNFT(args []string) error {
	return fmt.Errorf("nftables Netlink integration requires Linux")
}

func RunNSSQoSNativeApply(args []string) error {
	return fmt.Errorf("native nftables policy installation requires Linux")
}
