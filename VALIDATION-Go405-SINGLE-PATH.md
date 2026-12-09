# Go405 Single-Path – Validierung

Die Architekturprüfung für den integrierten Single-Path-Stand ist im Dokument
`ARCHITECTURE-Go405-INTEGRATED-CANDIDATE.md` beschrieben. Der aktuelle
CPU-Hotpath-Änderungsumfang und die tatsächlich ausgeführten Prüfungen sind in
`CPU-HOTPATH-OPTIMIZATION.md` und `VALIDATION-Go405-CPU-HOTPATH.md`
festgehalten.

Der vollständige `internal/traffic`-Testsatz wurde nicht als bestanden gewertet.
Ein echter Live-Capture-Test auf dem R7800, ein OpenWrt-SDK/IPK-Build und ein
CPU-A/B-Lauf auf dem R7800 sind nicht erfolgt. Es wird keine prozentuale
Gesamtsystem-CPU-Reduktion behauptet.
