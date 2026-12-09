//go:build !linux

package traffic

import "fmt"

type nl80211WiFiSnapshot struct {
	Rows          []WiFiCounter
	APInterfaces  int
	Success       int
	Failed        int
	TotalStations int
	TotalCounted  int
}

func readNL80211WiFiSnapshot(candidateNames []string) (nl80211WiFiSnapshot, error) {
	_ = candidateNames
	return nl80211WiFiSnapshot{}, fmt.Errorf("nl80211 Wi-Fi statistics are only available on Linux")
}
