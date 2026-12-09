# Go428 – unreferenzierte Quellcode-Pfade entfernen

## Ziel

Go428 ist eine Wartungsbereinigung des bestehenden Go427-Stands. Es sollen private Deklarationen entfernt werden, die innerhalb des Repositorys weder von Produktionscode noch von Tests referenziert werden. Die Bereinigung soll keine Erkennungs- oder Laufzeitsemantik ändern.

## Vorgehen

Die Kandidaten wurden über eine lokale AST-/Bezeichner-Referenzprüfung ermittelt und anschließend anhand ihrer Quellkontexte manuell geprüft. Es wurde kein externes `deadcode`-/`staticcheck`-Werkzeug ausgeführt; die Prüfung ist deshalb ein konservativer Repository-Scan mit manueller Sichtung und kein formaler Whole-Program-Callgraph-Beweis.

Entfernt wurden **45 private Deklarationen aus 21 Go-Dateien**. Darunter waren:

- verwaiste Aggregations-, DNS-, History-, Labeling-, Proxy-Attributions- und TC-Helfer;
- nicht mehr verwendete Capture-/BPF-Wrapper und ein ungenutzter VLAN-Filter-Helfer;
- doppelte/überholte QUIC- und NFT-Wrapper;
- ungenutzte interne Typen und Konstanten in AppStream, Config, RPC, Signal-Input und SNI.

Die vollständige Liste der entfernten Bezeichner ist im Änderungsstand festgehalten: `aggregate.go` (`resetConntrackGeneration`, `counterDelta64`, `compactCounts`, `compactDeviceCounts`, `compactHostCounts`); `appstream.go` (`jsonLookup`, `maxAppRecord`); `capture.go` (`captureIPAddresses`); `capture_packet_linux.go` (`packetSocketVLAN`, `attachIPTransportFilter`, `attachIPOnlyFilter`); `config.go` (`envInt`, `splitEnv`); `devlink_linux.go` (`devlinkParametersByID`); `dns.go` (`validDNS4`, `validDNS6`, `readDNSResolvedMap`); `domains_update.go` (`domainRuleOutput`, `isDomainCollection`); `helpers.go` (`nameOrDash`); `history.go` (`appendHistoryArray`, `localDayStart`, `historyPath`); `history_persist.go` (`restoreCalibrationFromTarget`, `mirrorCalibration`, `readHistoryJSONL`); `labelengine.go` (`flushRDNSReq`, `flowDisplayHost`); `linkaccount.go` (`resetComparisonWindow`, `defaultCalWindow`); `nss_qos_nft_hooks_linux.go` (`buildNFTDSCPFieldWriteExpressions`); `nss_qos_nft_native_full_linux.go` (`appendNFTU16Attribute`); `proxy_attribution.go` (`proxyCandidate`, `mulDivRound`, `subFloor`, `minUint64`); `quic.go` (`decryptQUICInitial`, `decodeQUICPacketNumber`); `rpcd.go` (`splitLFKeepCR`); `signal_input.go` (`runSignalAwareStdin`); `sni.go` (`sniEntryTupleIndex`); `tc.go` (`parseUintPtr`, `firstPointer`, `(*TCCollector).sampleDevice`, `addCounter`).

Zusätzlich wurde eine doppelte Zuweisung von `tcSample.AccountingAt` im Haupt-Poll-Pfad entfernt. Die durch das Entfernen eines NFT-Serialisierungshelfers nicht mehr benötigte `encoding/binary`-Importdeklaration wurde ebenfalls entfernt. Kommentare in `capture_packet_linux.go` wurden auf den weiterhin aktiven `packetSocketMetadata`-Pfad korrigiert.

## Bewusst erhalten

Öffentliche/extern nutzbare Eintrittspunkte, Bibliotheks- und libinjection-Daten, Protokoll-/Risiko-Sentinelwerte sowie ABI-Konstanten wurden nicht entfernt, auch wenn sie in der einfachen Referenzsuche keine internen Aufrufer hatten. Aktive Pfade wie `packetSocketMetadata`, `appendHistoryArrayWithTrim`, `decryptQUICInitialWithKeys` und `decodeQUICPacketNumberWithLargest` bleiben erhalten. Es wurden keine DPI-Dissektoren, Signaturregeln, BPF-Portkandidaten, Capture-Budgets, History-Formate oder LuCI-Funktionen entfernt.

## Laufzeit- und Binärgröße

Das statische ARMv7-EABI5-Binary ist **7.662.864 Byte** groß – exakt wie das Go427-Binary. Das passt dazu, dass der Go-Linker nicht referenzierte Funktionen bereits aus dem Link-Ergebnis ausschließt. Go428 reduziert damit Quellcode-Wartungsaufwand und doppelte/verwaiste Implementierungsoberflächen; eine kleinere Binärdatei oder CPU-Ersparnis wird nicht behauptet.
