# Third-party notices

Go429 has no direct third-party Go module dependencies. The Go backend uses the
Go standard library and does not link libndpi, libpcap, tcpdump or LibInjection.

## nDPI design references

Some protocol parsers independently reconstruct behavior from public nDPI
protocol documentation and wire-format specifications. This is a behavioral
reference, not copied or linked nDPI C code, compiled objects, libraries or
signature databases. See `packaging/NDPI-DESIGN-REFERENCE-NOTICE.md` and
`../openwrt/NDPI-DESIGN-REFERENCE-NOTICE.txt` for the retained design-reference
and licensing notes.
