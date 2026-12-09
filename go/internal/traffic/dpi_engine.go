package traffic

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// dpiDetectionEngine is the Go adapter for Netify's DetectionEngine base
// contract. Each engine owns its bidirectional flow state and publishes only
// validated detections. The registry owns ordering and lifecycle dispatch.
type dpiDetectionEngine interface {
	Name() string
	Priority() int
	ProcessPacket(packet networkPacket, raw []byte, now time.Time) bool
	DynamicUDPPorts(now time.Time) []uint16
	Flush(now time.Time, force bool) error
}

type dpiEngineSnapshot struct {
	engines []dpiDetectionEngine
}

type dpiEngineRegistry struct {
	mu       sync.Mutex
	engines  []dpiDetectionEngine
	snapshot atomic.Pointer[dpiEngineSnapshot]
}

func newDPIEngineRegistry() *dpiEngineRegistry {
	r := &dpiEngineRegistry{}
	r.snapshot.Store(&dpiEngineSnapshot{})
	return r
}

// publishLocked replaces the immutable dispatch view. Copying is important:
// readers may still be iterating the previous snapshot while a registration
// change publishes its successor.
func (r *dpiEngineRegistry) publishLocked() {
	engines := append([]dpiDetectionEngine(nil), r.engines...)
	r.snapshot.Store(&dpiEngineSnapshot{engines: engines})
}

func (r *dpiEngineRegistry) Register(engine dpiDetectionEngine) error {
	if r == nil || engine == nil {
		return errors.New("DPI engine registry and engine must be non-nil")
	}
	name := engine.Name()
	if name == "" {
		return errors.New("DPI engine name must not be empty")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, current := range r.engines {
		if current.Name() == name {
			return fmt.Errorf("DPI engine %q is already registered", name)
		}
	}
	r.engines = append(r.engines, engine)
	sort.SliceStable(r.engines, func(i, j int) bool {
		return r.engines[i].Priority() > r.engines[j].Priority()
	})
	r.publishLocked()
	return nil
}

func (r *dpiEngineRegistry) Unregister(name string) bool {
	if r == nil || name == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, engine := range r.engines {
		if engine.Name() != name {
			continue
		}
		r.engines = append(r.engines[:i], r.engines[i+1:]...)
		r.publishLocked()
		return true
	}
	return false
}

// ProcessPacket dispatches a packet to every registered engine in stable,
// descending priority order. It reads an immutable, atomically published engine
// snapshot, avoiding a mutex acquisition on every captured packet. The capture
// owner must serialize ProcessPacket with Flush and DynamicUDPPorts because the
// engines themselves contain mutable per-flow state. Registration changes may
// occur concurrently; an in-flight packet finishes on its original snapshot.
// Engines are independent: a protocol classifier must not prevent a metadata
// engine (for example TLS/SNI extraction) from seeing the same packet. The
// return value reports whether any engine accepted the packet; it is not an
// arbitration result between engine detections.
func (r *dpiEngineRegistry) ProcessPacket(packet networkPacket, raw []byte, now time.Time) bool {
	if r == nil {
		return false
	}
	snapshot := r.snapshot.Load()
	if snapshot == nil {
		return false
	}
	matched := false
	for _, engine := range snapshot.engines {
		if engine.ProcessPacket(packet, raw, now) {
			matched = true
		}
	}
	return matched
}

// DynamicUDPPorts combines transient ports requested by all registered DPI
// engines (for example TFTP transfer IDs) and returns a stable, deduplicated
// list suitable for the AF_PACKET filter update.
func (r *dpiEngineRegistry) DynamicUDPPorts(now time.Time) []uint16 {
	if r == nil {
		return nil
	}
	snapshot := r.snapshot.Load()
	if snapshot == nil || len(snapshot.engines) == 0 {
		return nil
	}
	ports := make(map[uint16]struct{})
	for _, engine := range snapshot.engines {
		for _, port := range engine.DynamicUDPPorts(now) {
			if port != 0 {
				ports[port] = struct{}{}
			}
		}
	}
	result := make([]uint16, 0, len(ports))
	for port := range ports {
		result = append(result, port)
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result
}

// Flush calls every engine even when an earlier engine reports an error, so
// one failing writer cannot prevent the others from committing their state.
func (r *dpiEngineRegistry) Flush(now time.Time, force bool) error {
	if r == nil {
		return nil
	}
	snapshot := r.snapshot.Load()
	if snapshot == nil {
		return nil
	}
	var errs []error
	for _, engine := range snapshot.engines {
		if err := engine.Flush(now, force); err != nil {
			errs = append(errs, fmt.Errorf("DPI engine %s: %w", engine.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// nativeDPIReader implements the engine contract for the currently ported
// Netify/nDPI-compatible dissector set. It owns bounded, per-flow state and
// keeps protocol-specific TCP/UDP parsing independent of registry dispatch.
func (r *nativeDPIReader) Name() string  { return "native-ndpi-compatible" }
func (r *nativeDPIReader) Priority() int { return 100 }
func (r *nativeDPIReader) ProcessPacket(packet networkPacket, raw []byte, now time.Time) bool {
	return r.processPacket(packet, now)
}
func (r *nativeDPIReader) DynamicUDPPorts(now time.Time) []uint16 {
	return r.dynamicUDPPorts(now)
}
func (r *nativeDPIReader) Flush(now time.Time, force bool) error {
	return r.flush(now, force)
}
