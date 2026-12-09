# Portierungs-Audit Go403

## Scope

Go403 ist eine verhaltensneutrale Implementierungsoptimierung des Go401-
Capture-Pfades. Die Änderungen betreffen ausschließlich das Linux-
AF_PACKET-Empfangs-/Pufferhandling, die Darstellung der Capture-Quell-MAC,
die Ancillary-Data-Auswertung und die interne Vergleichsstruktur des
Classic-BPF-Portfilters.

## Codeänderungen

- `go/internal/traffic/capture_packet_linux.go`
  - begrenzter 64-KiB-Puffer-Pool;
  - `Recvmsg` schreibt direkt in den wiederverwendeten Puffer;
  - eine zusätzliche vollständige Paketkopie entfällt;
  - MAC-Adresse wird als `[6]byte` transportiert;
  - Zeitstempel und VLAN-TCI werden in einem Control-Message-Durchlauf gelesen;
  - BPF-Portchecks behalten acht Hot-Candidates und balancieren den Rest bis
    80 Kandidaten; große Listen bleiben linear.
- `go/internal/traffic/capture_native.go`
  - Pufferfreigabe nach synchronem Paketverarbeitungspfad;
  - MAC-Map vergleicht feste Bytes und formatiert nur bei echter Änderung.
- `go/internal/traffic/capture_packet_other.go`
  - nicht-Linux-Stub für die Pufferfreigabe und konsistente Paketstruktur.
- Capture-/MAC-Tests erweitern die Filterexaktheit, Poolgrenze und MAC-Bytes.

## Verhaltensprüfung

Es wurden keine Candidate-Ports, Protokolltypen, BPF-Zulassungen,
DPI-Erkennungsregeln, DPI-Budgets, Zeitintervalle, TTLs oder Timeouts geändert.
Der BPF-Baum akzeptiert genau die deduplizierte Kandidatenmenge der
Eingabeliste. Die acht Hot-Candidates sind nur eine Reihenfolgeoptimierung.
Die MAC-Map-Datei und ihre persistierte Zeichenrepräsentation bleiben
rückwärtskompatibel.

## Prüfergebnisse

- `gofmt`: erfolgreich.
- Gezielte Tests zu BPF-Portexaktheit, dynamischen TFTP-Portlisten,
  Empfangspuffer-Pool, Capture-Filter, Timestamp und Capture-MAC: erfolgreich.
- Vollständige `internal/traffic`-Testsuite: in Go404 ausgeführt, siehe CHANGES-Go404.md (Go403-Stand: nicht vollständig)
nicht als bestanden bewertet.
- ARMv7-Cross-Build: wird im Release-Artefakt separat bestätigt.
- OpenWrt-SDK-/IPK-Build und erneute Live-Messung auf dem R7800: nicht erfolgt.

## Abnahmevorbehalt

Go403 darf nicht mit einer garantierten CPU-Prozent-Reduktion beworben werden,
bevor der Anwender denselben Router mit möglichst gleicher Last unter Go401 und
Go403 vergleicht. Die Optimierungen beseitigen konkrete Speicher-/Vergleichs-
Mehrarbeit ohne beabsichtigte Änderung an der erfassten Paketmenge.
