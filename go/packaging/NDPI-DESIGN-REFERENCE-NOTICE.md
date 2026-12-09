# nDPI design-reference notice

The Go backend is an independent, CGO-free implementation. It does not link,
load or bundle libndpi, nDPI C dissectors, compiled objects, protocol signature
databases or dual-licensed DNS/TLS/QUIC dissector material.

Some protocol recognition and metadata behavior has been reconstructed from
public nDPI documentation, public wire-format specifications and protocol RFCs.
This reference use does not imply full nDPI or Netify Agent parity. Go429 removes
the Netifyd/nDPI risk-scoring and security-inspection subsystem; current DPI
behavior is limited to application/protocol classification and metadata needed
by Traffic Chart. The project still makes no claim of full behavioral parity.

The retained nDPI licensing/design reference is documented in
`../../openwrt/NDPI-DESIGN-REFERENCE-NOTICE.txt`.
