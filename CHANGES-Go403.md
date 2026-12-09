# Go403 – verhaltensneutrale Capture-Optimierung für den Netgear R7800

## Ausgangslage

Go401 läuft auf dem Netgear R7800 (OpenWrt 24.10.6, `ipq806x/generic`,
`arm_cortex-a15_neon-vfpv4`). Die vom Anwender gelieferten Momentaufnahmen
zeigten rund 39–41 % CPU für `/usr/bin/trafficchartd capture`. Die Werte sind
Momentaufnahmen bei nicht vollständig kontrollierter Netzwerklast und daher
keine belastbare Vorher-/Nachher-Benchmarkbasis.

Go402 enthielt zwischenzeitlich Payload-Filter und eine Refresh-Drosselung.
Diese Änderungen wurden ausdrücklich verworfen und vor Go403 aus dem Code
entfernt. Go403 basiert auf dem Go401-Verhalten und ändert weder Paketannahme
noch DPI-/Metadaten-Semantik.

## Implementierte Optimierungen

1. **AF_PACKET-Empfangspuffer wiederverwenden.** `readLoop` erhält einen
   64-KiB-Puffer aus einem begrenzten Pool und übergibt `buffer[:n]` direkt an
   den synchronen Capture-Consumer. Die bisherige zusätzliche vollständige
   `append([]byte(nil), buffer[:n]...)`-Paketkopie entfällt. Der Consumer gibt
   den Puffer nach Abschluss der synchronen Parser-/DPI-Verarbeitung zurück.
   Daten, die über die Lebensdauer des einzelnen Pakets hinaus benötigt werden,
   bleiben weiterhin in den jeweiligen IP-, TCP-, DNS- und QUIC-Zuständen
   kopiert. Der globale Pool hält maximal 64 Puffer (4 MiB) dauerhaft vor;
   zusätzlich laufende/queued Empfangspuffer werden nicht künstlich begrenzt.

2. **MAC-Adresse als binären Wert transportieren.** Die sechs Bytes aus
   `sockaddr_ll` werden als `[6]byte` im Capture-Datensatz weitergegeben.
   Formatierung in den Textwert `xx:xx:xx:xx:xx:xx` findet erst statt, wenn
   ein IP-/VLAN-Mapping neu geschrieben werden muss. Unveränderte bekannte
   Zuordnungen werden anhand der sechs Bytes verglichen. Das persistierte
   `capture_mac.map`-Format bleibt vollständig kompatibel.

3. **Ancillary Data nur einmal parsen.** Kernel-Zeitstempel und
   `PACKET_AUXDATA`/VLAN-TCI werden in einem einzigen Aufruf von
   `ParseSocketControlMessage` ausgewertet. Ist ein Kernel-Zeitstempel
   verfügbar und aktiviert, wird der vorher redundante `time.Now()`-Aufruf
   übersprungen; `time.Now()` bleibt der Fallback, wenn der Kernel keinen
   Zeitstempel liefert.

4. **Classic-BPF-Portsuche mit Heißpräfix.** Die ersten acht Ports werden
   weiterhin in ihrer ursprünglichen Deklarationsreihenfolge linear geprüft.
   Das erhält den schnellen Pfad für früh gelistete, häufige Kandidaten wie
   DNS. Für den Rest werden Listen bis 80 Kandidaten als balancierter
   Entscheidungsbaum kompiliert. Größere dynamische Listen bleiben linear,
   damit der Classic-BPF-Filter unter der Linux-Grenze von 4096 Instruktionen
   bleibt. Der Filter testet exakt dieselbe normalisierte Kandidatenmenge.

5. **Paketbesitz ohne Closure-/Defer-Aufwand.** Der Capture-Loop gibt den
   Empfangspuffer nach der synchronen Verarbeitung explizit frei. Die beiden
   normalen vorzeitigen Rücksprünge (ungültiges IP-Datagramm oder ungültiger
   GTP-Payload) geben den Puffer ebenfalls vor `continue` zurück. Das vermeidet
   eine anonyme Closure und einen `defer`-Pfad pro Paket.

## Explizit unverändert

- Keine Protokolle oder Ports aus den Candidate-Listen entfernt oder ergänzt.
- Keine BPF-Zulassungsbedingungen oder Payload-Inhalte verändert.
- Keine TLS-, QUIC-, DNS-, GTP-, SCTP-, DCE/RPC- oder sonstigen DPI-Regeln
  abgeschaltet oder verkürzt.
- Keine DPI-Paketbudgets, Erkennungsintervalle, Refresh-Intervalle, TTLs,
  Timeouts oder History-Intervalle verlängert oder anderweitig verändert.
- Keine Filterung von TLS-Fortsetzungssegmenten oder QUIC-Short-Header-Paketen.
- `capture_mac.map`-Textformat, Flow-JSON und OpenWrt-Laufzeitpfade bleiben
  kompatibel.

Der BPF-Umbau ändert ausschließlich die Reihenfolge und Struktur der
Vergleichsinstruktionen für dieselbe Kandidatenmenge. `JGT`-Baum und lineare
Fälle werden im Test gegen die exakte Portmenge geprüft.

## Verifikation und bekannte Grenzen

- `gofmt` für alle geänderten Go-Dateien.
- Gezielte Capture-/BPF-/Puffer-/MAC-Regressionstests bestehen. Darunter:
  `TestBPFPortChecksBalancedTreeMatchesExactCandidateSet`,
  `TestNativePacketBufferPoolIsBoundedAndReleasesReusableStorage`,
  `TestNativeCaptureBPFSupportsMaximumDynamicTFTPPorts`,
  `TestPacketSocketSourceMACReturnsBytesWithoutFormatting` und die
  vorhandenen Capture-Filter-, Timestamp- und VLAN-bezogenen Tests.
- Die vollständige `go test ./internal/traffic`-Suite wurde nicht als Ganzes
  abgenommen; daraus wird kein vollständiger Testpass abgeleitet.
- Ein statischer ARMv7-/GOARM=7-Cross-Build für den R7800 wird separat
  bereitgestellt. Ein offizieller OpenWrt-SDK-/IPK-Build ist damit nicht
  gleichzusetzen.
- Die tatsächliche CPU-Wirkung ist auf dem R7800 mit Go403 unter möglichst
  gleicher Netzwerklast zu messen. Eine konkrete Reduktion wird nicht
  behauptet, bevor diese Messung vorliegt.
- `PACKET_MMAP`/`TPACKET_V3`, Batch-Receive, ein vollständiger
  Kernel-/Userspace-Flow-State-Filter und weitere Profiling-Arbeit bleiben
  mögliche spätere Optimierungen; sie sind nicht Teil dieses Releases.
