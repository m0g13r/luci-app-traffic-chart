# Go429 – Netifyd/nDPI-Risk-Subsystem entfernen

## Ziel

Traffic Chart benötigt aus dem übernommenen Netifyd-/nDPI-Umfeld App- und
Protokollerkennung sowie ausgewählte Flow-Metadaten. Die Risiko- und
Sicherheitsbewertung ist kein Bestandteil der TrafficChart-Funktionalität.
Go429 entfernt diese Funktion daher durchgängig aus Erzeugung, Flow-Zustand,
Persistenz und Export, statt sie lediglich per Default abzuschalten.

## Entfernt

- nDPI-Risk-Bitmap, Risk-Score, Risk-ID-Mapping, Severity-/Score-Hilfswerte
  und risk-spezifische Flow-Zustände bzw. Callbacks.
- HTTP-Exploit-, URL-Traversal-, SQLi-, XSS-, RCE-, verdächtige Binary-/MIME-
  und weitere HTTP-Risk-Prüfungen.
- DNS-Risk-Prüfungen, darunter EDNS-/Größen-, Fehler- und Fragment-Risk-
  Auswertungen. DNS-Wire-Dekodierung und DNS-Namen bleiben bestehen.
- TLS-Schwachstellen-/Risk-Prüfungen wie Weak-Cipher-, SNI-/ALPN-Mismatch-
  und verdächtige Extension-Verdikte. TLS-SNI, JA3/JA4/JA3S/JA4S,
  ausgehandeltes ALPN sowie benötigte Cipher-Metadaten bleiben bestehen.
- SSH-Version-/Cipher-Risk-Prüfungen. SSH-App-Erkennung, HASSH und Host-Key-
  Fingerprints bleiben bestehen.
- Cleartext-Credential-Inspektion bzw. Credential-Sammlung für Mail, Telnet
  und IRC sowie risk-bezogene Sonderprüfungen in weiteren Protokollen.
- Risk-Felder aus Flow-Zwischenspeicherung, Aggregation/FlowRow,
  Netify-Event-JSON und Netify-Soft-Dissector-Kontext bzw. -Filterung.
- Die UCI-/Environment-Option `dpi_risks` / `NATIVE_DPI_RISKS`.

## Entfernte Produktionskomponenten und Build-Abhängigkeiten

Die Go-Dateien `ndpi_risks.go`, `ndpi_tls_risks.go`, `native_dpi_url.go`,
`native_dpi_rce.go` und `native_dpi_sqli_hardening.go` sowie das Verzeichnis
`internal/traffic/libinjection/` sind entfernt. Ebenso entfallen die externe
Go-Abhängigkeit `github.com/corazawaf/libinjection-go`, deren Go-Proxy-Fallback,
Build-/Security-Patches und das Vorbereitungs-Script. `go.mod` ist nun
stdlib-only; `go.sum` ist leer. Der OpenWrt-Build führt keine Downloads oder
Drittanbieter-Patches mehr aus.

## Bewusst erhalten

- native App-/Protokollerkennung und Netify-Protokoll-/Master-IDs;
- DNS-Dekodierung, DNS-Namen und DNS-over-TCP-Framing;
- TLS-SNI, JA3/JA4/JA3S/JA4S, ALPN und ausgewählte TLS-Metadaten;
- QUIC-Erkennung und ihre App-/Protokollzuordnung;
- SSH-HASSH-Client-/Server-Fingerprints, Algorithmuslisten und Host-Key-
  Fingerprints;
- Munin-, Collectd-, Kerberos- und FastCGI-Metadaten sowie Flow-Zähler;
- Capture-/BPF-Portkandidaten, Paketparser und persistierte Traffic-Chart-Daten.

## `dpi.map`-Kompatibilität

Go429 schreibt neue `dpi.map`-Zeilen ohne Risk-Bitmap. Der Parser akzeptiert
weiterhin die Go428-Legacy-Varianten und verschiebt die bekannten Metadatenfelder
beim Lesen entsprechend; die alte Risk-Spalte wird übersprungen und verworfen.
Sie wird nicht in Flow-Zustand, Events oder neue Map-Zeilen übernommen.

## Release-Artefakt

Der statische Linux/ARMv7-EABI5-Build `bin/trafficchartd-go429-armv7` ist
6.488.216 Byte groß. Der Go428-Build in diesem Projektstand war 7.662.864 Byte;
die Differenz beträgt 1.174.648 Byte bzw. rund 15,33 %. Das ist eine gemessene
Binary-Größenänderung, keine CPU-/Laufzeitmessung.
