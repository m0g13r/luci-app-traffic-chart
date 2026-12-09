package traffic

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

type registryTestEngine struct {
	name     string
	priority int
	matched  bool
	ports    []uint16
	flushErr error
	calls    int
	flushes  int
	trace    *[]string
}

func (e *registryTestEngine) Name() string  { return e.name }
func (e *registryTestEngine) Priority() int { return e.priority }
func (e *registryTestEngine) ProcessPacket(networkPacket, []byte, time.Time) bool {
	e.calls++
	if e.trace != nil {
		*e.trace = append(*e.trace, e.name)
	}
	return e.matched
}
func (e *registryTestEngine) DynamicUDPPorts(time.Time) []uint16 { return e.ports }
func (e *registryTestEngine) Flush(time.Time, bool) error {
	e.flushes++
	return e.flushErr
}

func TestDPIEngineRegistryDispatchesEveryEngineInPriorityOrder(t *testing.T) {
	registry := newDPIEngineRegistry()
	var trace []string
	low := &registryTestEngine{name: "low", priority: 10, matched: true, trace: &trace}
	high := &registryTestEngine{name: "high", priority: 100, matched: true, trace: &trace}
	for _, engine := range []dpiDetectionEngine{low, high} {
		if err := registry.Register(engine); err != nil {
			t.Fatalf("register %s: %v", engine.Name(), err)
		}
	}
	if got := registry.engines[0].Name(); got != "high" {
		t.Fatalf("registry order begins with %q, want high-priority engine", got)
	}
	if !registry.ProcessPacket(networkPacket{}, nil, time.Unix(1_800_000_000, 0)) {
		t.Fatal("validated engine did not claim packet")
	}
	if high.calls != 1 || low.calls != 1 {
		t.Fatalf("dispatch count high=%d low=%d; every independent engine must see the packet", high.calls, low.calls)
	}
	if !reflect.DeepEqual(trace, []string{"high", "low"}) {
		t.Fatalf("engine packet order=%v, want priority order [high low]", trace)
	}
	trace = nil
	high.matched = false
	if !registry.ProcessPacket(networkPacket{}, nil, time.Unix(1_800_000_001, 0)) {
		t.Fatal("lower-priority engine match was not reported")
	}
	if high.calls != 2 || low.calls != 2 {
		t.Fatalf("second dispatch count high=%d low=%d, want 2/2", high.calls, low.calls)
	}
	if !reflect.DeepEqual(trace, []string{"high", "low"}) {
		t.Fatalf("second engine packet order=%v, want [high low]", trace)
	}
}

func TestDPIEngineRegistryCombinesDynamicPortsAndFlushesAllEngines(t *testing.T) {
	registry := newDPIEngineRegistry()
	first := &registryTestEngine{name: "first", priority: 10, ports: []uint16{50000, 69, 0}}
	second := &registryTestEngine{name: "second", priority: 20, ports: []uint16{69, 51000}}
	first.flushErr = errors.New("test flush error")
	if err := registry.Register(first); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(second); err != nil {
		t.Fatal(err)
	}
	ports := registry.DynamicUDPPorts(time.Now())
	if !reflect.DeepEqual(ports, []uint16{69, 50000, 51000}) {
		t.Fatalf("registry dynamic UDP ports=%v, want sorted unique ports", ports)
	}
	if err := registry.Flush(time.Now(), true); err == nil {
		t.Fatal("registry swallowed a flush error")
	}
	if first.flushes != 1 || second.flushes != 1 {
		t.Fatalf("flush counts first=%d second=%d; every engine must be flushed", first.flushes, second.flushes)
	}
}

func TestDPIEngineRegistryRejectsDuplicatesAndSupportsUnregister(t *testing.T) {
	registry := newDPIEngineRegistry()
	engine := &registryTestEngine{name: "duplicate", priority: 1}
	if err := registry.Register(engine); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(&registryTestEngine{name: "duplicate", priority: 2}); err == nil {
		t.Fatal("duplicate engine name was accepted")
	}
	if !registry.Unregister("duplicate") {
		t.Fatal("registered engine could not be unregistered")
	}
	if registry.Unregister("duplicate") {
		t.Fatal("unregister reported success for an absent engine")
	}
	if registry.ProcessPacket(networkPacket{}, nil, time.Now()) {
		t.Fatal("empty registry claimed a packet")
	}
}

func TestNativeDPIReaderImplementsEngineContract(t *testing.T) {
	reader := newNativeDPIReader("")
	var _ dpiDetectionEngine = reader
	if reader.Name() != "native-ndpi-compatible" || reader.Priority() != 100 {
		t.Fatalf("native DPI engine identity=%s/%d", reader.Name(), reader.Priority())
	}
}
