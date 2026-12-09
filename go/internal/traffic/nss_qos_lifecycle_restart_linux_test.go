//go:build linux

package traffic

import (
	"errors"
	"testing"
	"time"
)

func TestNSSQoSRestartAfterPartialQdiscFailureCleansAndRecreatesState(t *testing.T) {
	cfg := nssQoSSQMConfig{
		IFace: "eth0", IFaceRaw: "eth0", Uplink: 50000, Downlink: 100000,
		MinLimit: nssQoSDefaultMinLim,
	}

	state := struct {
		ifb      bool
		ifbUp    bool
		table    bool
		root     map[string]bool
		leaf     map[string]bool
		failLeaf bool
	}{
		root:     make(map[string]bool),
		leaf:     make(map[string]bool),
		failLeaf: true,
	}

	ops := nssQoSLifecycleOps{
		waitWAN:      func(string, string) error { return nil },
		ensureModule: func(string) error { return nil },
		linkExists:   func(name string) bool { return name == nssQoSIFBName && state.ifb },
		linkAdd: func(name, kind string) error {
			if name != nssQoSIFBName || kind != "nss_ifb" {
				t.Fatalf("unexpected IFB create %s/%s", name, kind)
			}
			state.ifb = true
			return nil
		},
		checkInstances: func() {},
		applyPolicy: func(string, string) error {
			state.table = true
			return nil
		},
		postApply: func() {},
		getMTU:    func(string) (uint64, error) { return 1500, nil },
		installQdisc: func(device string, _ uint64, _ uint64, _ uint64, _, _, _ string) error {
			return installNSSQdiscPair(device, func() error {
				state.root[device] = true
				return nil
			}, func() error {
				if device == "eth0" && state.failLeaf {
					state.failLeaf = false
					return errors.New("synthetic first-start leaf failure")
				}
				state.leaf[device] = true
				return nil
			})
		},
		deleteRoot: func(device string) error {
			delete(state.root, device)
			delete(state.leaf, device)
			return nil
		},
		linkUp: func(name string) error {
			if name != nssQoSIFBName || !state.ifb {
				return errors.New("IFB not present")
			}
			state.ifbUp = true
			return nil
		},
		sleep:       func(time.Duration) {},
		deleteTable: func() error { state.table = false; return nil },
		linkDown:    func(string) error { state.ifbUp = false; return nil },
		linkDelete: func(string) error {
			state.ifb = false
			return nil
		},
		kernelRelease: func() string { return "6.6.80" },
	}

	if err := runNSSQoSStart(cfg, ops); err == nil {
		t.Fatal("first start succeeded despite the injected egress child-qdisc failure")
	}
	if !state.table || !state.root["eth0"] || !state.root[nssQoSIFBName] || !state.leaf[nssQoSIFBName] {
		t.Fatalf("partial state after failed start does not match the shipped shell behavior: %+v", state)
	}

	if err := runNSSQoSStop(cfg, ops); err != nil {
		t.Fatalf("stop after partial start: %v", err)
	}
	if state.table || state.ifb || state.ifbUp || len(state.root) != 0 || len(state.leaf) != 0 {
		t.Fatalf("stop left stale nft/qdisc/IFB state: %+v", state)
	}

	if err := runNSSQoSStart(cfg, ops); err != nil {
		t.Fatalf("restart after cleanup: %v", err)
	}
	if !state.table || !state.ifb || !state.ifbUp || !state.root["eth0"] || !state.leaf["eth0"] || !state.root[nssQoSIFBName] || !state.leaf[nssQoSIFBName] {
		t.Fatalf("successful restart did not recreate full SQM state: %+v", state)
	}
}
