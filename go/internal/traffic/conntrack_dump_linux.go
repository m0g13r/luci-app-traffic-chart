//go:build linux

package traffic

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/maphash"
	"net/netip"
	"os"
	"syscall"
	"time"
)

const (
	conntrackDumpMessageNew = 0 // IPCTNL_MSG_CT_NEW
	conntrackDumpMessageGet = 1 // IPCTNL_MSG_CT_GET

	conntrackNLMRequest  = 0x01
	conntrackNLMDump     = 0x300
	conntrackNLMDumpIntr = 0x10

	ctaTupleReply    = 2
	ctaProtoInfo     = 4
	ctaConntrackID   = 13
	ctaTimeout       = 7 // CTA_TIMEOUT changes as the conntrack timer ticks; it is not part of Flow.
	ctaCountersOrig  = 9
	ctaCountersReply = 10

	ctaProtoInfoTCP      = 1
	ctaProtoInfoTCPState = 1
	ctaCountersPackets   = 1
	ctaCountersBytes     = 2

	conntrackDumpReceiveBuffer = 4 << 20
	conntrackDumpDatagramSize  = 1 << 20
	conntrackDumpTimeout       = 30 * time.Second
)

// ConntrackSnapshotReader reuses decoded entries whose ctnetlink attributes are
// unchanged between two complete dumps. It is single-goroutine by design; the
// daemon owns one instance for its lifetime. The cache is committed only after
// NLMSG_DONE, so an interrupted or partial dump can never evict good entries.
type ConntrackSnapshotReader struct {
	fastPath bool
	hashSeed maphash.Seed
	cache    conntrackSnapshotCache
	spare    conntrackSnapshotCache
	hits     uint64
	misses   uint64
}

const conntrackFastPathMaxEntries = 20000

type conntrackReplyTuple struct {
	src, dst         [16]byte
	srcPort, dstPort uint16
	flags            uint8
}

const (
	conntrackReplySrcValid uint8 = 1 << iota
	conntrackReplyDstValid
	conntrackReplySrcV4
	conntrackReplyDstV4
)

func compactConntrackReply(flow Flow) conntrackReplyTuple {
	var reply conntrackReplyTuple
	reply.srcPort, reply.dstPort = flow.ReplySPort, flow.ReplyDPort
	if flow.ReplySrc.IsValid() {
		reply.flags |= conntrackReplySrcValid
		if flow.ReplySrc.Is4() {
			reply.flags |= conntrackReplySrcV4
			addr := flow.ReplySrc.As4()
			copy(reply.src[12:], addr[:])
		} else {
			addr := flow.ReplySrc.As16()
			reply.src = addr
		}
	}
	if flow.ReplyDst.IsValid() {
		reply.flags |= conntrackReplyDstValid
		if flow.ReplyDst.Is4() {
			reply.flags |= conntrackReplyDstV4
			addr := flow.ReplyDst.As4()
			copy(reply.dst[12:], addr[:])
		} else {
			addr := flow.ReplyDst.As16()
			reply.dst = addr
		}
	}
	return reply
}

func (reply conntrackReplyTuple) addresses() (netip.Addr, netip.Addr) {
	var src, dst netip.Addr
	if reply.flags&conntrackReplySrcValid != 0 {
		if reply.flags&conntrackReplySrcV4 != 0 {
			var addr [4]byte
			copy(addr[:], reply.src[12:])
			src = netip.AddrFrom4(addr)
		} else {
			src = netip.AddrFrom16(reply.src)
		}
	}
	if reply.flags&conntrackReplyDstValid != 0 {
		if reply.flags&conntrackReplyDstV4 != 0 {
			var addr [4]byte
			copy(addr[:], reply.dst[12:])
			dst = netip.AddrFrom4(addr)
		} else {
			dst = netip.AddrFrom16(reply.dst)
		}
	}
	return src, dst
}

// conntrackCachedFlow is the compact, immutable form kept by the snapshot
// cache. Most conntrack reply tuples are exactly the reverse of the original
// tuple. In that common case replyIndex is zero and the reply side is derived
// when materializing the public Flow. Only NAT/asymmetric tuples consume an
// entry in conntrackSnapshotCache.replies.
type conntrackCachedFlow struct {
	protocol, state  string
	src, dst         netip.Addr
	srcMAC, dstMAC   string
	srcPort, dstPort uint16
	replyIndex       uint32 // zero: no reserved slot; otherwise one-based index in cache.replies
	bytes, packets   [2]uint64
	conntrackID      uint32
	fwmark           uint32
	zone, extraID    string
	vlanID           uint16
	flags            uint8
}

const (
	conntrackCachedHasID uint8 = 1 << iota
	conntrackCachedHasVLAN
	conntrackCachedHasReplyOverride
)

func conntrackReplyIsReverse(flow Flow) bool {
	return flow.ReplySrc == flow.Dst && flow.ReplyDst == flow.Src &&
		flow.ReplySPort == flow.DstPort && flow.ReplyDPort == flow.SrcPort
}

func compactConntrackFlow(flow Flow) conntrackCachedFlow {
	cached := conntrackCachedFlow{
		protocol: flow.Protocol, state: flow.State,
		src: flow.Src, dst: flow.Dst,
		srcMAC: flow.SrcMAC, dstMAC: flow.DstMAC,
		srcPort: flow.SrcPort, dstPort: flow.DstPort,
		bytes: flow.Bytes, packets: flow.Packets,
		conntrackID: flow.ConntrackID, fwmark: flow.Fwmark,
		zone: flow.Zone, extraID: flow.ExtraID,
		vlanID: flow.VLANID,
	}
	if flow.HasConntrackID {
		cached.flags |= conntrackCachedHasID
	}
	if flow.HasVLANID {
		cached.flags |= conntrackCachedHasVLAN
	}
	return cached
}

func (cached conntrackCachedFlow) materialize(replies []conntrackReplyTuple) Flow {
	flow := Flow{
		Protocol: cached.protocol, State: cached.state,
		Src: cached.src, Dst: cached.dst,
		SrcMAC: cached.srcMAC, DstMAC: cached.dstMAC,
		SrcPort: cached.srcPort, DstPort: cached.dstPort,
		Bytes: cached.bytes, Packets: cached.packets,
		ConntrackID: cached.conntrackID, HasConntrackID: cached.flags&conntrackCachedHasID != 0,
		Fwmark: cached.fwmark,
		Zone:   cached.zone, ExtraID: cached.extraID,
		VLANID: cached.vlanID, HasVLANID: cached.flags&conntrackCachedHasVLAN != 0,
	}
	if cached.flags&conntrackCachedHasReplyOverride == 0 {
		flow.ReplySrc, flow.ReplyDst = cached.dst, cached.src
		flow.ReplySPort, flow.ReplyDPort = cached.dstPort, cached.srcPort
	} else if index := int(cached.replyIndex - 1); index >= 0 && index < len(replies) {
		reply := replies[index]
		flow.ReplySrc, flow.ReplyDst = reply.addresses()
		flow.ReplySPort, flow.ReplyDPort = reply.srcPort, reply.dstPort
	}
	return flow
}

const (
	conntrackPayloadBlockSize        = 4096
	conntrackPayloadInitialBlockSize = 256
)

// conntrackPayloadBlock groups immutable canonical payload bytes for many
// entries. Blocks grow geometrically from a small initial size to the normal
// 4-KiB ceiling, so sparse updates do not pin mostly empty 4-KiB allocations.
// Oversized single entries use exact-sized storage without splitting a record.
type conntrackPayloadBlock struct {
	// Keep the byte storage in its own exact-sized allocation. Embedding a
	// 4-KiB array in this pointer-bearing struct rounds every block up to a
	// larger allocator size class and wastes more memory than the payloads
	// saved by grouping them.
	data []byte
	used uint32
}

func (b *conntrackPayloadBlock) bytes() []byte {
	if b == nil || int(b.used) > len(b.data) {
		return nil
	}
	return b.data[:b.used]
}

type conntrackPayloadRef struct {
	block  *conntrackPayloadBlock
	offset uint32
	length uint32
}

func (ref conntrackPayloadRef) bytes() []byte {
	if ref.block == nil {
		return nil
	}
	data := ref.block.bytes()
	start, end := int(ref.offset), int(ref.offset+ref.length)
	if start < 0 || end < start || end > len(data) {
		return nil
	}
	return data[start:end]
}

type conntrackFastEntry struct {
	payload conntrackPayloadRef
	flow    conntrackCachedFlow
}

type conntrackSnapshotCache struct {
	// The map stores compact indices rather than large Flow-bearing values.
	// Go otherwise allocates an indirect heap object for each large map value.
	// A contiguous slice keeps each generation to a small number of backing
	// allocations while retaining exact payload verification on every hit.
	entries              map[uint64]uint32
	values               []conntrackFastEntry
	replies              []conntrackReplyTuple  // populated only for non-reversed NAT/asymmetric tuples
	currentPayloadBlock  *conntrackPayloadBlock // append-only block for this staging generation
	nextPayloadBlockSize int                    // geometric growth, reset for each generation
	count                int
	highWaterCount       int // largest staged count or map allocation hint seen by this cache
}

const (
	conntrackCacheTrimMinHighWater = 1024
	conntrackCacheTrimRatio        = 4
)

func conntrackCacheCapacityFor(live int) int {
	if live <= 0 {
		return 0
	}
	// Keep modest headroom so gradual growth after a large drop does not
	// immediately force another allocation on the next poll.
	return live + live/4
}

func (cache *conntrackSnapshotCache) recordHighWater() {
	if cache != nil && cache.count > cache.highWaterCount {
		cache.highWaterCount = cache.count
	}
}

func (cache *conntrackSnapshotCache) shouldTrimFor(liveCount int) bool {
	return cache != nil && cache.highWaterCount >= conntrackCacheTrimMinHighWater &&
		liveCount <= cache.highWaterCount/conntrackCacheTrimRatio
}

// trimOversizedFor compacts a newly committed active generation after a large
// fall in table size. Go maps cannot release bucket storage via clear, so the
// map is rebuilt only after a 4x drop from a meaningful high-water mark.
func (cache *conntrackSnapshotCache) trimOversizedFor(liveCount int) {
	if cache == nil {
		return
	}
	cache.recordHighWater()
	if !cache.shouldTrimFor(liveCount) {
		return
	}
	if cache.entries != nil {
		compact := make(map[uint64]uint32, len(cache.entries))
		for digest, slot := range cache.entries {
			compact[digest] = slot
		}
		cache.entries = compact
	}
	if cap(cache.values) > conntrackCacheCapacityFor(len(cache.values)) {
		compact := make([]conntrackFastEntry, len(cache.values), conntrackCacheCapacityFor(len(cache.values)))
		copy(compact, cache.values)
		cache.values = compact
	}
	if cap(cache.replies) > conntrackCacheCapacityFor(len(cache.replies)) {
		compact := make([]conntrackReplyTuple, len(cache.replies), conntrackCacheCapacityFor(len(cache.replies)))
		copy(compact, cache.replies)
		cache.replies = compact
	}
	cache.highWaterCount = liveCount
}

// releaseGenerationReferences turns a committed generation into reusable
// scratch storage. The next generation may share some of its immutable blocks,
// but the spare cache itself must not keep obsolete blocks or cached strings
// alive for another polling interval. After a >=4x fall from a meaningful peak,
// drop map buckets and backing arrays as well as their pointer-bearing entries.
func (cache *conntrackSnapshotCache) releaseGenerationReferences(liveCount int) {
	if cache == nil {
		return
	}
	cache.recordHighWater()
	if cache.shouldTrimFor(liveCount) {
		cache.entries = nil
		cache.values = nil
		cache.replies = nil
		cache.currentPayloadBlock = nil
		cache.nextPayloadBlockSize = conntrackPayloadInitialBlockSize
		cache.count = 0
		cache.highWaterCount = 0
		return
	}
	clear(cache.entries)
	clear(cache.values)
	cache.values = cache.values[:0]
	cache.replies = cache.replies[:0]
	cache.currentPayloadBlock = nil
	cache.nextPayloadBlockSize = conntrackPayloadInitialBlockSize
	cache.count = 0
}

// NewConntrackSnapshotReader creates a persistent reader. fastPath mirrors the
// original FASTPATH/fastpath option (enabled by default in OpenWrt config).
func NewConntrackSnapshotReader(fastPath bool) *ConntrackSnapshotReader {
	return &ConntrackSnapshotReader{
		fastPath: fastPath,
		hashSeed: maphash.MakeSeed(),
		cache:    conntrackSnapshotCache{entries: make(map[uint64]uint32)},
	}
}

// FastPathStats reports parser-cache effectiveness and current bounded size.
func (r *ConntrackSnapshotReader) FastPathStats() (hits, misses uint64, entries int) {
	if r == nil {
		return 0, 0, 0
	}
	return r.hits, r.misses, r.cache.count
}

// Read obtains one complete ctnetlink table snapshot. A Flow reused from the
// previous complete dump carries an internal snapshotUnchanged hint. The
// aggregator may use that hint only after its own AWK-compatible idle/resolver
// eligibility checks; otherwise it processes the Flow normally.
func (r *ConntrackSnapshotReader) Read() ([]Flow, error) {
	flows, err := r.readWithDump(readConntrackDumpEntries)
	if err != nil {
		return nil, err
	}
	if err := annotateConntrackSnapshotFlows(flows); err != nil {
		return nil, err
	}
	return flows, nil
}

// ReadInto fills dst's backing array when it has enough capacity, avoiding a
// fresh large []Flow allocation on every polling cycle. The caller owns the
// returned slice and may reuse it only after synchronous processing has ended.
// A failed/partial dump returns nil and never commits its flow slice.
func (r *ConntrackSnapshotReader) ReadInto(dst []Flow) ([]Flow, error) {
	flows, err := r.readWithDumpInto(dst, readConntrackDumpEntries)
	if err != nil {
		return nil, err
	}
	if err := annotateConntrackSnapshotFlows(flows); err != nil {
		return nil, err
	}
	return flows, nil
}

func annotateConntrackSnapshotFlows(flows []Flow) error {
	needsProcIdentity := false
	for _, flow := range flows {
		if isSecurityAssociationProtocol(flow.Protocol) {
			needsProcIdentity = true
			break
		}
	}
	if !needsProcIdentity {
		return nil
	}
	path := conntrackProcFilePath()
	file, openErr := os.Open(path)
	if openErr != nil {
		return fmt.Errorf("open procfs conntrack identities %q: %w", path, openErr)
	}
	identityErr := annotateSecurityAssociationSPIs(flows, file)
	closeErr := file.Close()
	if identityErr != nil {
		return identityErr
	}
	if closeErr != nil {
		return fmt.Errorf("close procfs conntrack identities %q: %w", path, closeErr)
	}
	return nil
}

func (r *ConntrackSnapshotReader) readWithDump(dump func(func([]byte) error) error) ([]Flow, error) {
	return r.readWithDumpInto(nil, dump)
}

func (r *ConntrackSnapshotReader) readWithDumpInto(dst []Flow, dump func(func([]byte) error) error) ([]Flow, error) {
	if r == nil {
		return nil, errors.New("conntrack snapshot reader is nil")
	}
	if dump == nil {
		return nil, errors.New("conntrack snapshot dump function is nil")
	}
	originalFlowLen := len(dst)
	flowCapacity := r.cache.count
	if flowCapacity < 1024 {
		flowCapacity = 1024
	}
	flows := dst[:0]
	if cap(flows) < flowCapacity {
		flows = make([]Flow, 0, flowCapacity)
	}
	var next conntrackSnapshotCache
	var oldCacheValues []conntrackFastEntry
	var oldCacheReplies []conntrackReplyTuple
	if r.fastPath {
		// Double-buffer generation maps and value slices. The current cache
		// remains immutable during the dump; the spare map is cleared and
		// repopulated. After commit, old value references are zeroed before that
		// generation becomes scratch, while its backing arrays remain reusable.
		next = r.spare
		if next.entries == nil {
			// The map hint is itself a high-water allocation: even when the new
			// generation is much smaller, its buckets may still reflect the prior
			// active count. Include the hint so a later drop can release them.
			next.entries = make(map[uint64]uint32, r.cache.count)
			if r.cache.count > next.highWaterCount {
				next.highWaterCount = r.cache.count
			}
		} else {
			clear(next.entries)
		}
		// Reuse the values backing array without clearing the stable-flow prefix:
		// each newly staged entry overwrites it. Only a shorter or failed dump
		// needs to clear stale pointer-bearing tail entries for the GC.
		oldCacheValues = next.values
		next.values = next.values[:0]
		oldCacheReplies = next.replies
		next.replies = next.replies[:0]
		// Blocks referenced by the active generation remain immutable. Hit
		// entries share those references; changed entries start a new arena.
		next.currentPayloadBlock = nil
		next.nextPayloadBlockSize = conntrackPayloadInitialBlockSize
		next.count = 0
	}
	err := dump(func(payload []byte) error {
		flow, err := r.decodeEntry(payload, &next)
		if err != nil {
			return err
		}
		flows = append(flows, flow)
		return nil
	})
	if err != nil {
		// The dump may have grown beyond dst's capacity and caused append to
		// allocate a new buffer. Clear both the caller's previous slice and any
		// partially decoded entries without assuming they share a backing array.
		clear(dst)
		clear(flows)
		if r.fastPath {
			// Remember a partial staging peak too: the backing map/slices may have
			// grown even though this generation is discarded.
			if len(next.values) > next.highWaterCount {
				next.highWaterCount = len(next.values)
			}
			// A partial generation is never published. Clear both the old and any
			// newly-grown staging slice so no uncommitted Flow/canonical references
			// remain reachable. Keep whichever backing array has more capacity.
			clear(next.entries)
			clear(oldCacheValues)
			clear(next.values)
			clear(oldCacheReplies)
			clear(next.replies)
			if cap(oldCacheValues) > cap(next.values) {
				next.values = oldCacheValues[:0]
			} else {
				next.values = next.values[:0]
			}
			if cap(oldCacheReplies) > cap(next.replies) {
				next.replies = oldCacheReplies[:0]
			} else {
				next.replies = next.replies[:0]
			}
			next.currentPayloadBlock = nil
			next.nextPayloadBlockSize = conntrackPayloadInitialBlockSize
			next.count = 0
			r.spare = next
		}
		return nil, err
	}
	if len(flows) <= cap(dst) && originalFlowLen > len(flows) {
		// Reused Flow structs can contain strings and cached metadata. Clear the
		// unused tail when a snapshot shrinks so old entries are not retained by
		// the caller's backing array or accidentally observed by a future reader.
		clear(dst[len(flows):originalFlowLen])
	}
	if r.fastPath {
		if cap(next.values) == cap(oldCacheValues) && len(next.values) < len(oldCacheValues) {
			// The append path reused the same backing array; clear only the now
			// unused tail. The common stable-size snapshot has no clearing work.
			clear(next.values[len(next.values):len(oldCacheValues)])
		}
		if cap(next.replies) == cap(oldCacheReplies) && len(next.replies) < len(oldCacheReplies) {
			clear(next.replies[len(next.replies):len(oldCacheReplies)])
		}
		next.trimOversizedFor(next.count)
		oldGeneration := r.cache
		oldGeneration.releaseGenerationReferences(next.count)
		r.spare = oldGeneration
		r.cache = next
	} else {
		r.cache = conntrackSnapshotCache{}
		r.spare = conntrackSnapshotCache{}
	}
	return flows, nil
}

// ReadConntrackSnapshot is the stateless compatibility wrapper. Long-running
// daemons should retain a ConntrackSnapshotReader to benefit from FASTPATH.
func ReadConntrackSnapshot() ([]Flow, error) {
	return NewConntrackSnapshotReader(false).Read()
}

func (r *ConntrackSnapshotReader) decodeEntry(payload []byte, next *conntrackSnapshotCache) (Flow, error) {
	if !r.fastPath {
		return parseConntrackDumpEntry(payload)
	}
	digest, err := conntrackFastPayloadDigest(payload, r.hashSeed)
	if err != nil {
		return Flow{}, fmt.Errorf("conntrack fast-path fingerprint: %w", err)
	}
	if slot, ok := r.cache.entries[digest]; ok && int(slot) < len(r.cache.values) {
		cached := r.cache.values[slot]
		equal, compareErr := canonicalConntrackFastPayloadEqual(cached.payload.bytes(), payload)
		if compareErr != nil {
			return Flow{}, fmt.Errorf("conntrack fast-path compare: %w", compareErr)
		}
		if equal {
			r.hits++
			// The old generation remains immutable until the whole new dump
			// commits. Its canonical bytes can therefore be shared directly with
			// the next generation instead of allocating and copying them again.
			var reply conntrackReplyTuple
			hasReplyOverride := cached.flow.flags&conntrackCachedHasReplyOverride != 0
			if hasReplyOverride {
				if index := int(cached.flow.replyIndex - 1); index < len(r.cache.replies) {
					reply = r.cache.replies[index]
				} else {
					hasReplyOverride = false
				}
			}
			stageConntrackFastCompactEntry(next, digest, cached.payload, cached.flow, reply, hasReplyOverride)
			flow := cached.flow.materialize(r.cache.replies)
			flow.snapshotUnchanged = true
			return flow, nil
		}
	}
	flow, err := parseConntrackDumpEntry(payload)
	if err != nil {
		return Flow{}, err
	}
	// Do not retain canonical bytes for entries that the hard cache bound will
	// reject. The previous per-entry copy became garbage here; arena storage
	// would otherwise keep those refused payloads alive for the whole generation.
	if _, exists := next.entries[digest]; !exists && next.count >= conntrackFastPathMaxEntries {
		r.misses++
		return flow, nil
	}
	canonical, err := next.storeCanonicalPayload(payload)
	if err != nil {
		return Flow{}, fmt.Errorf("conntrack fast-path canonical payload: %w", err)
	}
	r.misses++
	stageConntrackFastEntryRef(next, digest, canonical, flow)
	return flow, nil
}

func nextConntrackPayloadBlockSize(previous, payloadLen int) int {
	if payloadLen > conntrackPayloadBlockSize {
		return payloadLen
	}
	size := previous
	if size < conntrackPayloadInitialBlockSize {
		size = conntrackPayloadInitialBlockSize
	}
	if size > conntrackPayloadBlockSize {
		size = conntrackPayloadBlockSize
	}
	for size < payloadLen && size < conntrackPayloadBlockSize {
		size *= 2
	}
	if size < payloadLen {
		size = payloadLen
	}
	return size
}

func (cache *conntrackSnapshotCache) payloadBlockFor(payloadLen int) *conntrackPayloadBlock {
	if cache == nil || payloadLen <= 0 {
		return nil
	}
	if block := cache.currentPayloadBlock; block != nil && payloadLen <= len(block.data)-int(block.used) {
		return block
	}
	previous := cache.nextPayloadBlockSize
	if previous == 0 {
		previous = conntrackPayloadInitialBlockSize
	}
	size := nextConntrackPayloadBlockSize(previous, payloadLen)
	block := &conntrackPayloadBlock{data: make([]byte, size)}
	if payloadLen <= conntrackPayloadBlockSize {
		cache.currentPayloadBlock = block
		if size < conntrackPayloadBlockSize {
			cache.nextPayloadBlockSize = size * 2
		} else {
			cache.nextPayloadBlockSize = conntrackPayloadBlockSize
		}
	}
	return block
}

func (cache *conntrackSnapshotCache) storeCanonicalBytes(canonical []byte) conntrackPayloadRef {
	if cache == nil || len(canonical) == 0 {
		return conntrackPayloadRef{}
	}
	block := cache.payloadBlockFor(len(canonical))
	if block == nil {
		return conntrackPayloadRef{}
	}
	offset := block.used
	copy(block.data[int(offset):], canonical)
	block.used += uint32(len(canonical))
	return conntrackPayloadRef{block: block, offset: offset, length: uint32(len(canonical))}
}

func (cache *conntrackSnapshotCache) storeCanonicalPayload(payload []byte) (conntrackPayloadRef, error) {
	canonicalLen, err := canonicalConntrackFastPayloadLen(payload)
	if err != nil {
		return conntrackPayloadRef{}, err
	}
	if cache == nil || canonicalLen == 0 {
		return conntrackPayloadRef{}, errors.New("cannot store an empty canonical conntrack payload")
	}
	block := cache.payloadBlockFor(canonicalLen)
	if block == nil {
		return conntrackPayloadRef{}, errors.New("cannot reserve conntrack payload block")
	}
	offset := block.used
	out, err := appendCanonicalConntrackFastPayload(block.data[:int(offset)], payload)
	if err != nil {
		return conntrackPayloadRef{}, err
	}
	if len(out) > len(block.data) {
		return conntrackPayloadRef{}, errors.New("canonical conntrack payload exceeded its reserved block")
	}
	block.used = uint32(len(out))
	return conntrackPayloadRef{block: block, offset: offset, length: uint32(canonicalLen)}, nil
}

func stageConntrackFastEntry(next *conntrackSnapshotCache, digest uint64, canonical []byte, flow Flow) {
	if next == nil {
		return
	}
	ref := next.storeCanonicalBytes(canonical)
	stageConntrackFastEntryRef(next, digest, ref, flow)
}

func stageConntrackFastEntryRef(next *conntrackSnapshotCache, digest uint64, canonical conntrackPayloadRef, flow Flow) {
	cached := compactConntrackFlow(flow)
	reply := compactConntrackReply(flow)
	stageConntrackFastCompactEntry(next, digest, canonical, cached, reply, !conntrackReplyIsReverse(flow))
}

func stageConntrackFastCompactEntry(next *conntrackSnapshotCache, digest uint64, canonical conntrackPayloadRef, cached conntrackCachedFlow, reply conntrackReplyTuple, hasReplyOverride bool) {
	if next == nil || next.entries == nil {
		return
	}
	slot, exists := next.entries[digest]
	if !exists && next.count >= conntrackFastPathMaxEntries {
		return
	}
	var reservedReplyIndex uint32
	if exists && int(slot) < len(next.values) {
		reservedReplyIndex = next.values[slot].flow.replyIndex
	}
	if reservedReplyIndex > 0 && int(reservedReplyIndex-1) < len(next.replies) {
		// Keep one reply slot reserved per digest candidate, even when a
		// collision replacement switches back to the derived reverse tuple.
		// A later NAT candidate can reuse this same slot without orphan growth.
		cached.replyIndex = reservedReplyIndex
		if hasReplyOverride {
			next.replies[reservedReplyIndex-1] = reply
		}
	} else if hasReplyOverride {
		next.replies = append(next.replies, reply)
		cached.replyIndex = uint32(len(next.replies))
	} else {
		// replyIndex from the previous generation is not an index into this
		// generation's reply slice.
		cached.replyIndex = 0
	}
	if hasReplyOverride {
		cached.flags |= conntrackCachedHasReplyOverride
	} else {
		cached.flags &^= conntrackCachedHasReplyOverride
	}
	entry := conntrackFastEntry{payload: canonical, flow: cached}
	if exists {
		// A digest collision is resolved by replacing the candidate at its slot.
		// Lookup always compares canonical bytes, so this can only cause a miss.
		if int(slot) < len(next.values) {
			next.values[slot] = entry
		}
		return
	}
	// conntrackFastPathMaxEntries is 20,000, so a uint32 slot index
	// cannot overflow on any supported architecture. The count bound above
	// is sufficient and avoids an unrepresentable int constant on 32-bit ARM.
	newSlot := uint32(len(next.values))
	next.values = append(next.values, entry)
	next.entries[digest] = newSlot
	next.count++
}

// conntrackFastPayloadDigest hashes the conntrack envelope and all attributes
// except CTA_TIMEOUT without materializing a canonical copy. The randomized
// maphash seed makes chosen collisions impractical; callers still verify every
// match byte-for-byte, so the digest is never trusted as the identity itself.
func conntrackFastPayloadDigest(payload []byte, seed maphash.Seed) (uint64, error) {
	if len(payload) < nfgenMsgLen {
		return 0, errors.New("short conntrack dump entry")
	}
	var hash maphash.Hash
	hash.SetSeed(seed)
	_, _ = hash.Write(payload[:nfgenMsgLen])
	order := nativeNetlinkOrder()
	data := payload[nfgenMsgLen:]
	for len(data) > 0 {
		if len(data) < 4 {
			return 0, errors.New("truncated attribute header")
		}
		length := int(order.Uint16(data[:2]))
		if length < 4 || length > len(data) {
			return 0, fmt.Errorf("invalid attribute length %d", length)
		}
		typ := order.Uint16(data[2:4]) & 0x3fff
		aligned := (length + 3) &^ 3
		span := aligned
		if aligned > len(data) {
			if length != len(data) {
				return 0, errors.New("truncated attribute padding")
			}
			span = length
		}
		if typ != ctaTimeout {
			_, _ = hash.Write(data[:span])
		}
		data = data[span:]
	}
	return hash.Sum64(), nil
}

// canonicalConntrackFastPayloadEqual compares the stored canonical bytes with
// a new raw netlink payload while skipping CTA_TIMEOUT. It avoids allocating a
// temporary byte slice for every unchanged flow on each poll.
func canonicalConntrackFastPayloadEqual(canonical, payload []byte) (bool, error) {
	if len(payload) < nfgenMsgLen {
		return false, errors.New("short conntrack dump entry")
	}
	canonicalOffset := 0
	compare := func(part []byte) bool {
		end := canonicalOffset + len(part)
		if end > len(canonical) || !bytes.Equal(canonical[canonicalOffset:end], part) {
			return false
		}
		canonicalOffset = end
		return true
	}
	if !compare(payload[:nfgenMsgLen]) {
		return false, nil
	}
	order := nativeNetlinkOrder()
	data := payload[nfgenMsgLen:]
	for len(data) > 0 {
		if len(data) < 4 {
			return false, errors.New("truncated attribute header")
		}
		length := int(order.Uint16(data[:2]))
		if length < 4 || length > len(data) {
			return false, fmt.Errorf("invalid attribute length %d", length)
		}
		typ := order.Uint16(data[2:4]) & 0x3fff
		aligned := (length + 3) &^ 3
		span := aligned
		if aligned > len(data) {
			if length != len(data) {
				return false, errors.New("truncated attribute padding")
			}
			span = length
		}
		if typ != ctaTimeout && !compare(data[:span]) {
			return false, nil
		}
		data = data[span:]
	}
	return canonicalOffset == len(canonical), nil
}

// canonicalConntrackFastPayload copies every conntrack attribute except
// CTA_TIMEOUT. The timeout is deliberately excluded because it decreases on
// every poll and is not part of the Flow consumed by the aggregator. All tuple,
// counter, protocol-state, mark, zone, ID and helper attributes remain covered.
// Attribute order and padding are preserved; harmless reordering merely causes
// a cache miss, never a false hit. Production cache hits use the streaming
// digest/equality helpers above and do not call this allocating function.
func canonicalConntrackFastPayloadLen(payload []byte) (int, error) {
	if len(payload) < nfgenMsgLen {
		return 0, errors.New("short conntrack dump entry")
	}
	total := nfgenMsgLen
	order := nativeNetlinkOrder()
	data := payload[nfgenMsgLen:]
	for len(data) > 0 {
		if len(data) < 4 {
			return 0, errors.New("truncated attribute header")
		}
		length := int(order.Uint16(data[:2]))
		if length < 4 || length > len(data) {
			return 0, fmt.Errorf("invalid attribute length %d", length)
		}
		typ := order.Uint16(data[2:4]) & 0x3fff
		aligned := (length + 3) &^ 3
		span := aligned
		if aligned > len(data) {
			if length != len(data) {
				return 0, errors.New("truncated attribute padding")
			}
			span = length
		}
		if typ != ctaTimeout {
			total += span
		}
		data = data[span:]
	}
	return total, nil
}

func appendCanonicalConntrackFastPayload(dst, payload []byte) ([]byte, error) {
	if len(payload) < nfgenMsgLen {
		return dst, errors.New("short conntrack dump entry")
	}
	dst = append(dst, payload[:nfgenMsgLen]...)
	order := nativeNetlinkOrder()
	data := payload[nfgenMsgLen:]
	for len(data) > 0 {
		if len(data) < 4 {
			return dst, errors.New("truncated attribute header")
		}
		length := int(order.Uint16(data[:2]))
		if length < 4 || length > len(data) {
			return dst, fmt.Errorf("invalid attribute length %d", length)
		}
		typ := order.Uint16(data[2:4]) & 0x3fff
		aligned := (length + 3) &^ 3
		span := aligned
		if aligned > len(data) {
			if length != len(data) {
				return dst, errors.New("truncated attribute padding")
			}
			span = length
		}
		if typ != ctaTimeout {
			dst = append(dst, data[:span]...)
		}
		data = data[span:]
	}
	return dst, nil
}

func canonicalConntrackFastPayload(payload []byte) ([]byte, error) {
	capacity, err := canonicalConntrackFastPayloadLen(payload)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, capacity)
	return appendCanonicalConntrackFastPayload(out, payload)
}

// readConntrackDumpEntries streams each entry from one complete ctnetlink
// dump to a consumer. It never reports success until NLMSG_DONE is received.
// Consumers must not publish partial state when this function returns an error.
func readConntrackDumpEntries(consume func([]byte) error) error {
	if consume == nil {
		return errors.New("conntrack dump consumer is nil")
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, conntrackNetlinkProtocol)
	if err != nil {
		return fmt.Errorf("open conntrack dump socket: %w", err)
	}
	defer syscall.Close(fd)

	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, conntrackDumpReceiveBuffer)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("bind conntrack dump socket: %w", err)
	}
	local, err := syscall.Getsockname(fd)
	if err != nil {
		return fmt.Errorf("get conntrack netlink port id: %w", err)
	}
	localNL, ok := local.(*syscall.SockaddrNetlink)
	if !ok {
		return errors.New("conntrack dump socket returned a non-netlink address")
	}

	seq := uint32(time.Now().UnixNano())
	if seq == 0 {
		seq = 1
	}
	request := makeConntrackDumpRequest(seq, localNL.Pid)
	if err := syscall.Sendto(fd, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("request conntrack table dump: %w", err)
	}

	timeval := syscall.NsecToTimeval(int64(2 * time.Second))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeval); err != nil {
		return fmt.Errorf("set conntrack dump receive timeout: %w", err)
	}

	deadline := time.Now().Add(conntrackDumpTimeout)
	buffer := make([]byte, conntrackDumpDatagramSize)
	for {
		n, _, flags, _, recvErr := syscall.Recvmsg(fd, buffer, nil, 0)
		if recvErr != nil {
			if errors.Is(recvErr, syscall.EINTR) {
				continue
			}
			if errors.Is(recvErr, syscall.EAGAIN) || errors.Is(recvErr, syscall.EWOULDBLOCK) {
				if time.Now().After(deadline) {
					return fmt.Errorf("conntrack table dump timed out after %s", conntrackDumpTimeout)
				}
				continue
			}
			if errors.Is(recvErr, syscall.ENOBUFS) {
				return fmt.Errorf("conntrack table dump lost netlink data: %w", recvErr)
			}
			return fmt.Errorf("receive conntrack table dump: %w", recvErr)
		}
		if flags&syscall.MSG_TRUNC != 0 {
			return errors.New("conntrack table dump datagram was truncated")
		}
		if n == 0 {
			continue
		}
		done, parseErr := parseConntrackDumpDatagramEntries(buffer[:n], seq, consume)
		if parseErr != nil {
			return fmt.Errorf("decode conntrack table dump: %w", parseErr)
		}
		if done {
			return nil
		}
	}
}

func makeConntrackDumpRequest(seq, portID uint32) []byte {
	order := nativeNetlinkOrder()
	request := make([]byte, nlmsgHeaderLen+nfgenMsgLen)
	order.PutUint32(request[0:4], uint32(len(request)))
	order.PutUint16(request[4:6], uint16(nfnetlinkSubsystemCT<<8|conntrackDumpMessageGet))
	order.PutUint16(request[6:8], conntrackNLMRequest|conntrackNLMDump)
	order.PutUint32(request[8:12], seq)
	order.PutUint32(request[12:16], portID)
	request[16] = syscall.AF_UNSPEC
	request[17] = 0 // NFNETLINK_V0
	binary.BigEndian.PutUint16(request[18:20], 0)
	return request
}

func parseConntrackDumpDatagram(data []byte, seq uint32) ([]Flow, bool, error) {
	flows := make([]Flow, 0, 8)
	done, err := parseConntrackDumpDatagramEntries(data, seq, func(payload []byte) error {
		flow, parseErr := parseConntrackDumpEntry(payload)
		if parseErr != nil {
			return parseErr
		}
		flows = append(flows, flow)
		return nil
	})
	return flows, done, err
}

func parseConntrackDumpDatagramEntries(data []byte, seq uint32, consume func([]byte) error) (bool, error) {
	order := nativeNetlinkOrder()
	for len(data) > 0 {
		if len(data) < nlmsgHeaderLen {
			return false, errors.New("truncated netlink message header")
		}
		length := int(order.Uint32(data[:4]))
		if length < nlmsgHeaderLen || length > len(data) {
			return false, fmt.Errorf("invalid netlink message length %d", length)
		}
		messageType := order.Uint16(data[4:6])
		messageFlags := order.Uint16(data[6:8])
		messageSeq := order.Uint32(data[8:12])
		if messageSeq != seq {
			return false, fmt.Errorf("netlink sequence %d does not match dump request %d", messageSeq, seq)
		}
		if messageFlags&conntrackNLMDumpIntr != 0 {
			return false, errors.New("kernel interrupted conntrack table dump")
		}
		payload := data[nlmsgHeaderLen:length]
		switch messageType {
		case nlmsgNoop:
		case nlmsgError:
			if len(payload) < 4 {
				return false, errors.New("short netlink error message")
			}
			code := int32(order.Uint32(payload[:4]))
			if code != 0 {
				return false, fmt.Errorf("kernel rejected conntrack dump: %w", syscall.Errno(-code))
			}
		case nlmsgOverrun:
			return false, errors.New("kernel reported conntrack netlink overrun")
		case nlmsgDone:
			if len(payload) >= 4 {
				code := int32(order.Uint32(payload[:4]))
				if code != 0 {
					return false, fmt.Errorf("conntrack dump completion failed: %w", syscall.Errno(-code))
				}
			}
			return true, nil
		default:
			if messageType>>8 == nfnetlinkSubsystemCT && (messageType&0xff == conntrackDumpMessageNew || messageType&0xff == conntrackDumpMessageGet) {
				if err := consume(payload); err != nil {
					return false, err
				}
			}
		}
		aligned := (length + 3) &^ 3
		if aligned > len(data) {
			if length == len(data) {
				data = nil
			} else {
				return false, errors.New("truncated netlink message padding")
			}
		} else {
			data = data[aligned:]
		}
	}
	return false, nil
}

func hasNetlinkAttr(attrs map[uint16][]byte, typ uint16) bool {
	_, ok := attrs[typ]
	return ok
}

var conntrackTCPStates = [...]string{
	"NONE", "SYN_SENT", "SYN_RECV", "ESTABLISHED", "FIN_WAIT",
	"CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE", "SYN_SENT2",
	"RETRANS", "UNACK",
}

func parseConntrackDumpEntry(payload []byte) (Flow, error) {
	var flow Flow
	if len(payload) < nfgenMsgLen {
		return flow, errors.New("short conntrack dump entry")
	}
	if payload[1] != 0 {
		return flow, fmt.Errorf("unsupported conntrack nfnetlink version %d", payload[1])
	}
	if binary.BigEndian.Uint16(payload[2:4]) != 0 {
		return flow, fmt.Errorf("conntrack nfgen reserved ID is non-zero: %#x", binary.BigEndian.Uint16(payload[2:4]))
	}
	order := nativeNetlinkOrder()
	var original, replyData, zoneData, idData, markData, countersOrig, countersReply, protoInfo []byte
	var hasOrig, hasReply, hasZoneAttr, hasID, hasMark bool
	attrData := payload[nfgenMsgLen:]
	for len(attrData) > 0 {
		typ, val, rest, ok, err := nextNetlinkAttr(attrData, order)
		if err != nil {
			return flow, fmt.Errorf("conntrack entry attributes: %w", err)
		}
		if !ok {
			break
		}
		attrData = rest
		switch typ {
		case ctaTupleOrig:
			original, hasOrig = val, true
		case ctaTupleReply:
			replyData, hasReply = val, true
		case ctaZone:
			zoneData, hasZoneAttr = val, true
		case ctaConntrackID:
			idData, hasID = val, true
		case ctaMark:
			markData, hasMark = val, true
		case ctaCountersOrig:
			countersOrig = val
		case ctaCountersReply:
			countersReply = val
		case ctaProtoInfo:
			protoInfo = val
		}
	}
	if !hasOrig {
		return flow, errors.New("conntrack entry has no original tuple")
	}
	var originalFamily uint8
	var err error
	flow, originalFamily, err = parseConntrackNetlinkTupleWithFamily(original)
	if err != nil {
		return flow, fmt.Errorf("original tuple: %w", err)
	}
	if !hasReply {
		return flow, errors.New("conntrack entry has no reply tuple")
	}
	reply, replyFamily, err := parseConntrackNetlinkTupleWithFamily(replyData)
	if err != nil {
		return flow, fmt.Errorf("reply tuple: %w", err)
	}
	if payload[0] != originalFamily || payload[0] != replyFamily {
		return flow, fmt.Errorf("conntrack nfgen family %d does not match tuple families %d and %d", payload[0], originalFamily, replyFamily)
	}
	if reply.Protocol != flow.Protocol {
		return flow, fmt.Errorf("conntrack tuple protocol mismatch: %s and %s", flow.Protocol, reply.Protocol)
	}
	// ctnetlink can carry the zone both inside the original/reply tuple and
	// once on the conntrack entry. Treat CTA_ZONE as authoritative, but reject
	// contradictory representations rather than merging two isolation
	// domains into one Flow.Key().
	entryZone, hasEntryZone, err := decodeConntrackZone(zoneData, hasZoneAttr, "conntrack zone")
	if err != nil {
		return flow, err
	}
	if flow.Zone != "" && reply.Zone != "" && flow.Zone != reply.Zone {
		return flow, fmt.Errorf("conntrack original/reply tuple zone mismatch: %s and %s", flow.Zone, reply.Zone)
	}
	if hasEntryZone {
		if flow.Zone != "" && flow.Zone != entryZone {
			return flow, fmt.Errorf("conntrack entry/tuple zone mismatch: entry %s, tuple %s", entryZone, flow.Zone)
		}
		if reply.Zone != "" && reply.Zone != entryZone {
			return flow, fmt.Errorf("conntrack entry/tuple zone mismatch: entry %s, tuple %s", entryZone, reply.Zone)
		}
		flow.Zone = entryZone
	} else if flow.Zone == "" {
		flow.Zone = reply.Zone
	}
	if flow.Zone == "" {
		flow.Zone = "0"
	}
	flow.ReplySrc, flow.ReplyDst = reply.Src, reply.Dst
	flow.ReplySPort, flow.ReplyDPort = reply.SrcPort, reply.DstPort
	if hasID {
		if len(idData) != 4 {
			return flow, fmt.Errorf("conntrack ID has invalid size %d", len(idData))
		}
		flow.ConntrackID = binary.BigEndian.Uint32(idData)
		flow.HasConntrackID = true
	}
	if hasMark {
		if len(markData) != 4 {
			return flow, fmt.Errorf("conntrack mark has invalid size %d", len(markData))
		}
		flow.Fwmark = binary.BigEndian.Uint32(markData)
	}
	// Standard ctnetlink does not expose the procfs SPI token used by the
	// shipped AWK key. Keep CTA_ID only as a provisional decoder identity when
	// present; ConntrackSnapshotReader.Read replaces it with the exact first
	// spi= token from CT_FILE before a Flow reaches the aggregator. Do not
	// reject a missing CTA_ID here: procfs SPI remains the authoritative key.
	if (flow.Protocol == "esp" || flow.Protocol == "ah") && flow.HasConntrackID {
		flow.ExtraID = fmt.Sprintf("ctid=%08x", flow.ConntrackID)
	}
	if flow.Zone == "" {
		flow.Zone = "0"
	}
	flow.Bytes[0], flow.Packets[0], err = parseConntrackCounters(countersOrig)
	if err != nil {
		return flow, fmt.Errorf("original counters: %w", err)
	}
	flow.Bytes[1], flow.Packets[1], err = parseConntrackCounters(countersReply)
	if err != nil {
		return flow, fmt.Errorf("reply counters: %w", err)
	}
	flow.State, err = parseConntrackProtocolState(protoInfo, flow.Protocol)
	if err != nil {
		return flow, fmt.Errorf("protocol state: %w", err)
	}
	return flow, nil
}

func parseConntrackCounters(data []byte) (bytes, packets uint64, err error) {
	if len(data) == 0 {
		return 0, 0, nil // Accounting may be disabled in the kernel.
	}
	order := nativeNetlinkOrder()
	var bytesVal, packetsVal []byte
	for len(data) > 0 {
		typ, val, rest, ok, attrErr := nextNetlinkAttr(data, order)
		if attrErr != nil {
			return 0, 0, attrErr
		}
		if !ok {
			break
		}
		data = rest
		switch typ {
		case ctaCountersBytes:
			bytesVal = val
		case ctaCountersPackets:
			packetsVal = val
		}
	}
	if len(bytesVal) == 8 {
		bytes = binary.BigEndian.Uint64(bytesVal[:8])
	} else if len(bytesVal) != 0 {
		return 0, 0, fmt.Errorf("byte counter has invalid size %d", len(bytesVal))
	}
	if len(packetsVal) == 8 {
		packets = binary.BigEndian.Uint64(packetsVal[:8])
	} else if len(packetsVal) != 0 {
		return 0, 0, fmt.Errorf("packet counter has invalid size %d", len(packetsVal))
	}
	return bytes, packets, nil
}

func parseConntrackProtocolState(data []byte, protocol string) (string, error) {
	if len(data) == 0 || protocol != "tcp" {
		return "", nil
	}
	order := nativeNetlinkOrder()
	var tcpInfo []byte
	for len(data) > 0 {
		typ, val, rest, ok, err := nextNetlinkAttr(data, order)
		if err != nil {
			return "", err
		}
		if !ok {
			break
		}
		data = rest
		if typ == ctaProtoInfoTCP {
			tcpInfo = val
		}
	}
	if len(tcpInfo) == 0 {
		return "", nil
	}
	var state []byte
	for len(tcpInfo) > 0 {
		typ, val, rest, ok, err := nextNetlinkAttr(tcpInfo, order)
		if err != nil {
			return "", err
		}
		if !ok {
			break
		}
		tcpInfo = rest
		if typ == ctaProtoInfoTCPState {
			state = val
		}
	}
	if len(state) == 0 {
		return "", nil
	}
	if len(state) != 1 {
		return "", fmt.Errorf("TCP state has invalid size %d", len(state))
	}
	if int(state[0]) >= len(conntrackTCPStates) {
		return "", fmt.Errorf("unknown TCP state %d", state[0])
	}
	return conntrackTCPStates[state[0]], nil
}
