//go:build linux

package traffic

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTCResolutionMarksRuntimeL3WANAsFallback(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	if err := os.MkdirAll(filepath.Join(sysnet, "eth0", "statistics"), 0700); err != nil {
		t.Fatal(err)
	}
	writeEmpty := func(name string) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	t.Setenv("TC_QDISC_FILE", writeEmpty("qdisc"))
	t.Setenv("TC_CLASS_FILE", writeEmpty("classes"))
	t.Setenv("TC_FILTER_FILE", writeEmpty("filters"))
	t.Setenv("ROUTE4_FILE", writeEmpty("routes4"))
	t.Setenv("ROUTE6_FILE", writeEmpty("routes6"))
	uciFile := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(uciFile, []byte("config trafficchart 'global'\noption backend 'generic'\n"), 0600); err != nil {
		t.Fatal(err)
	}

	socketPath := filepath.Join(root, "ubus.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("UBUS_SOCKET", socketPath)
	serverErr := make(chan error, 1)
	go func() {
		defer close(serverErr)
		for i := 0; i < 5; i++ { // resolve PPE probes, then the full tc_detect_wan_dev PPE/L3 priority chain.
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverErr <- acceptErr
				return
			}
			serveErr := func() error {
				defer conn.Close()
				if err := writeUbusMessage(conn, ubusMsgHello, 0, 42, nil); err != nil {
					return err
				}
				lookup, err := readUbusMessage(conn)
				if err != nil {
					return err
				}
				attrs, err := parseBlobAttributeMap(lookup.body)
				if err != nil {
					return err
				}
				object := strings.TrimRight(string(attrs[ubusAttrObjPath]), "\x00")
				response := map[string]any{}
				switch object {
				case "network.interface.wan":
					response = map[string]any{"device": "eth0", "l3_device": "eth0"}
				case "network.interface.wan6":
					response = map[string]any{"device": "", "l3_device": ""}
				default:
					return net.ErrClosed
				}
				if err := writeUbusMessage(conn, ubusMsgData, lookup.seq, 0, appendBlobAttribute(nil, ubusAttrObjID, uint32Bytes(99))); err != nil {
					return err
				}
				if err := writeUbusMessage(conn, ubusMsgStatus, lookup.seq, 0, appendBlobAttribute(nil, ubusAttrStatus, uint32Bytes(0))); err != nil {
					return err
				}
				invoke, err := readUbusMessage(conn)
				if err != nil {
					return err
				}
				data := appendBlobAttribute(nil, ubusAttrData, encodeBlobMessageTable(response))
				if err := writeUbusMessage(conn, ubusMsgData, invoke.seq, 99, data); err != nil {
					return err
				}
				return writeUbusMessage(conn, ubusMsgStatus, invoke.seq, 99, appendBlobAttribute(nil, ubusAttrStatus, uint32Bytes(0)))
			}()
			if serveErr != nil {
				serverErr <- serveErr
				return
			}
		}
		serverErr <- nil
	}()

	collector := &TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uciFile}
	got := collector.resolve(time.Unix(1_800_200_000, 0))
	if len(got.WANs) != 1 || got.WANs[0].Iface != "eth0" {
		t.Fatalf("runtime WAN resolution = %#v, want only eth0", got.WANs)
	}
	if !got.Fallback {
		t.Fatal("runtime L3 WAN fallback was not marked")
	}
	wantDiag := "no shaper found - using raw counters of eth0 (no configured rate)"
	if got.Diag != wantDiag {
		t.Fatalf("TC_DIAG = %q, want %q", got.Diag, wantDiag)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("fake ubus server: %v", err)
	}
}

func TestTCFallbackCacheRechecksConfiguredLogicalWANBeforeDefaultRoute(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for _, dev := range []string{"eth0", "eth1"} {
		if err := os.MkdirAll(filepath.Join(sysnet, dev, "statistics"), 0700); err != nil {
			t.Fatal(err)
		}
	}

	writeFile := func(name, content string) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	t.Setenv("ROUTE4_FILE", writeFile("routes4", "default via 192.0.2.1 dev eth0 metric 10\n"))
	t.Setenv("ROUTE6_FILE", writeFile("routes6", ""))
	t.Setenv("TC_QDISC_FILE", writeFile("qdisc", ""))
	t.Setenv("TC_CLASS_FILE", writeFile("classes", ""))
	t.Setenv("TC_FILTER_FILE", writeFile("filters", ""))

	uciFile := writeFile("trafficchart", "config trafficchart 'global'\noption backend 'generic'\noption wan_dev 'uplink'\n")
	listener, err := net.Listen("unix", filepath.Join(root, "ubus.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("UBUS_SOCKET", listener.Addr().String())

	// The configured logical interface is initially down, then netifd activates
	// it on eth1 without changing UCI or the still-present eth0 default route.
	// tc_resolve_cached re-runs the complete tc_detect_wan_dev priority chain,
	// so it must notice uplink before accepting the cached eth0 fallback.
	var uplinkL3 atomic.Value
	uplinkL3.Store("")
	serverErr := make(chan error, 1)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			serveErr := func() error {
				defer conn.Close()
				if err := writeUbusMessage(conn, ubusMsgHello, 0, 42, nil); err != nil {
					return err
				}
				lookup, err := readUbusMessage(conn)
				if err != nil {
					return err
				}
				attrs, err := parseBlobAttributeMap(lookup.body)
				if err != nil {
					return err
				}
				object := strings.TrimRight(string(attrs[ubusAttrObjPath]), "\x00")
				response := map[string]any{"device": "", "l3_device": ""}
				if object == "network.interface.uplink" {
					device := uplinkL3.Load().(string)
					response = map[string]any{"device": device, "l3_device": device}
				}
				if err := writeUbusMessage(conn, ubusMsgData, lookup.seq, 0, appendBlobAttribute(nil, ubusAttrObjID, uint32Bytes(99))); err != nil {
					return err
				}
				if err := writeUbusMessage(conn, ubusMsgStatus, lookup.seq, 0, appendBlobAttribute(nil, ubusAttrStatus, uint32Bytes(0))); err != nil {
					return err
				}
				invoke, err := readUbusMessage(conn)
				if err != nil {
					return err
				}
				data := appendBlobAttribute(nil, ubusAttrData, encodeBlobMessageTable(response))
				if err := writeUbusMessage(conn, ubusMsgData, invoke.seq, 99, data); err != nil {
					return err
				}
				return writeUbusMessage(conn, ubusMsgStatus, invoke.seq, 99, appendBlobAttribute(nil, ubusAttrStatus, uint32Bytes(0)))
			}()
			if serveErr != nil {
				select {
				case serverErr <- serveErr:
				default:
				}
				return
			}
		}
	}()
	closeServer := func() {
		_ = listener.Close()
		<-serverDone
		select {
		case err := <-serverErr:
			t.Errorf("fake ubus server: %v", err)
		default:
		}
	}
	defer closeServer()

	collector := &TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uciFile}
	t0 := time.Unix(1_800_300_000, 0)
	first := collector.resolve(t0)
	if len(first.WANs) != 1 || first.WANs[0].Iface != "eth0" || !first.Fallback {
		t.Fatalf("initial unresolved configured WAN should use eth0 fallback: %#v", first)
	}
	if want := runShippedTCDetectWANDev(t, sysnet, "eth0", ""); first.WANs[0].Iface != want {
		t.Fatalf("initial Go WAN=%q, shipped tc_detect_wan_dev=%q", first.WANs[0].Iface, want)
	}

	uplinkL3.Store("eth1")
	second := collector.resolve(t0.Add(4 * time.Second))
	if len(second.WANs) != 1 || second.WANs[0].Iface != "eth1" {
		t.Fatalf("cache hit ignored newly active configured wan_dev: %#v; want eth1", second)
	}
	if want := runShippedTCDetectWANDev(t, sysnet, "eth0", "eth1"); second.WANs[0].Iface != want {
		t.Fatalf("post-activation Go WAN=%q, shipped tc_detect_wan_dev=%q", second.WANs[0].Iface, want)
	}
	if second.CacheAt.Equal(first.CacheAt) {
		t.Fatalf("configured WAN activation did not rebuild the cached resolution: cache timestamp stayed %v", first.CacheAt)
	}
}

// runShippedTCDetectWANDev executes the original OpenWrt helper with BusyBox
// and deterministic uci/ubus/ip/jsonfilter functions. It is the reference side
// of the configured-wan_dev cache-invalidation fixture above.
func runShippedTCDetectWANDev(t *testing.T, sysnet, route4, uplinkL3 string) string {
	t.Helper()
	bb := requireBusyBox(t)
	common := filepath.Clean(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-common"))
	root := t.TempDir()
	r4 := writeFixtureFile(t, root, "routes4", "default via 192.0.2.1 dev "+route4+" metric 10\n")
	r6 := writeFixtureFile(t, root, "routes6", "")
	stubs := filepath.Join(root, "bin")
	if err := os.MkdirAll(stubs, 0755); err != nil {
		t.Fatal(err)
	}
	for _, applet := range []string{"awk", "cat", "head", "sed", "grep"} {
		if err := os.Symlink(bb, filepath.Join(stubs, applet)); err != nil {
			t.Fatal(err)
		}
	}
	script := `
. "$TC_COMMON"
uci() { printf '%s\n' "$WAN_DEV"; }
ubus() {
    case "$2" in
        network.interface.uplink) printf '{"device":"%s","l3_device":"%s"}\\n' "$UPLINK_L3" "$UPLINK_L3" ;;
        *) printf '{"device":"","l3_device":""}\\n' ;;
    esac
}
jsonfilter() {
    local json expr key value
    json=$(cat)
    while [ "$#" -gt 0 ]; do
        if [ "$1" = "-e" ]; then
            expr="$2"
            case "$expr" in
                @.device) key=device ;;
                @.l3_device) key=l3_device ;;
                *) key= ;;
            esac
            if [ -n "$key" ]; then
                value=$(printf '%s\n' "$json" | sed -n "s/.*\\\"$key\\\":\\\"\\([^\\\"]*\\)\\\".*/\\1/p")
                [ -n "$value" ] && printf '%s\n' "$value"
            fi
            shift 2
        else
            shift
        fi
    done
}
ip() { case "$1" in -4) cat "$ROUTE4" ;; -6) cat "$ROUTE6" ;; esac; }
tc_detect_wan_dev
`
	cmd := exec.Command(bb, "sh", "-c", script)
	cmd.Env = []string{
		"PATH=" + stubs,
		"TC_COMMON=" + common,
		"TC_SYSNET=" + sysnet,
		"WAN_DEV=uplink",
		"UPLINK_L3=" + uplinkL3,
		"ROUTE4=" + r4,
		"ROUTE6=" + r6,
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run shipped tc_detect_wan_dev: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}
