package main

import (
	"log"
	"os"
	"os/signal"
	"runtime/pprof"
	"syscall"
	"time"
)

const (
	defaultCPUProfilePath     = "/tmp/trafficchartd-cpu.pprof"
	defaultCPUProfileDuration = 30 * time.Second
)

// startCPUProfileOnSignal installs an opt-in, low-overhead diagnostic hook.
// No profiling work is performed unless SIGUSR2 is explicitly sent to the
// daemon. The profile covers the integrated aggregator and packet-capture
// goroutines because they share one process/runtime.
func startCPUProfileOnSignal() {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGUSR2)
	go func() {
		defer signal.Stop(signals)
		for range signals {
			file, err := os.OpenFile(defaultCPUProfilePath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
			if err != nil {
				log.Printf("trafficchartd: open CPU profile %s: %v", defaultCPUProfilePath, err)
				continue
			}
			if err := file.Chmod(0600); err != nil {
				_ = file.Close()
				log.Printf("trafficchartd: protect CPU profile %s: %v", defaultCPUProfilePath, err)
				continue
			}
			if err := pprof.StartCPUProfile(file); err != nil {
				_ = file.Close()
				log.Printf("trafficchartd: start CPU profile: %v", err)
				continue
			}
			log.Printf("trafficchartd: CPU profile started for %s (SIGUSR2); output=%s", defaultCPUProfileDuration, defaultCPUProfilePath)
			timer := time.NewTimer(defaultCPUProfileDuration)
			<-timer.C
			pprof.StopCPUProfile()
			if err := file.Close(); err != nil {
				log.Printf("trafficchartd: close CPU profile: %v", err)
			}
			log.Printf("trafficchartd: CPU profile completed; output=%s", defaultCPUProfilePath)
		}
	}()
}
