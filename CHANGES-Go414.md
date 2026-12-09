# Go414 – DPI-All-Port-Kette und Netify-Community-Signaturpfad

## Fehlerursachen

1. Die All-Port-Option wurde zwar am Capture-Einstieg verwendet, die
   persistierte SNI-Wiederherstellung filterte aber weiterhin ausschließlich
   Standard-TLS-Ports. Valide SNI-Daten auf alternativen Ports gingen dadurch
   nach dem Capture wieder verloren.
2. Die QUIC/SNI-Zuordnung im Flow-Labeler prüfte bislang nur UDP 443/8443;
   alternative UDP-Ports aus dem All-Port-Modus erreichten die App-Zuordnung
   nicht zuverlässig.
3. Die Netify-kompatible Signaturauflösung benutzte bislang nur den alten
   Traffic-Chart-Standardpfad. Netify Agent v5 dokumentiert die Community-Datei
   unter `/etc/netifyd/netify-apps.dat`.

## Änderungen

- All-port SNI reload accepts persisted, previously validated SNI rows on
  non-standard ports only when all-port mode is enabled.
- QUIC SNI lookup now honours all-port mode for arbitrary UDP destination ports.
- Signature discovery prioritizes the configured path, then the documented
  Netify Agent Community file, then the Agent config path and the legacy
  Traffic Chart location.
- Updated the Go/OpenWrt package version to Go414 / 414.
- Added tests for SNI restore on UDP 49152, authenticated QUIC SNI flow mapping
  on UDP 49152, signature path selection and config default/override.

## Boundaries

No nDPI C library was added. No complete nDPI 6.0 dissector/risk/fingerprint
implementation was imported. No Netify commercial/community signature corpus
was bundled. The Netify loader's core format lineage remains Agent 4.5.13; its
full compatibility with current v5 `.dat` datasets, particularly all `nsd`
expression behavior, remains unverified without a real installed dataset.
