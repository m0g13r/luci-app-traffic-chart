# Go269 – LDAP/CLDAP und RADIUS zur nativen DPI ergänzt

## Umsetzung

- Ergänzung eigenständiger LDAP-Dissektion für TCP/389 und CLDAP/LDAP über
  UDP/389. Die Erkennung verlangt ein vollständiges BER-gerahmtes
  `LDAPMessage`, eine gültige nicht-negative `messageID`, ein bekanntes
  LDAP-Operations-Tag und vollständig begrenzte BER-Elemente der Operation.
- Optionale LDAP-Controls werden als `Controls`-/`Control`-Sequenz geprüft:
  nichtleere numerische LDAP-OID, optionale einbyte-BOOLEAN-Codierung und
  optionaler OCTET-STRING-Wert. Unbekannte Operations-Tags, ungültige
  Längenformen, abgeschnittene BER-Werte, negative oder nicht-minimale
  Message-IDs und ungültige Controls werden verworfen.
- LDAP-TCP verwendet die bestehende begrenzte TCP-Stream-Reassembly; LDAP/CLDAP
  über UDP wird nur auf Port 389 und nach vollständiger LDAPMessage-Prüfung
  klassifiziert.
- Ergänzung eines RADIUS-UDP-Dissektors für Authentifizierung,
  Accounting- und Dynamic-Authorization-Codes. Die Prüfung umfasst gültige
  Codewerte, eine im UDP-Datagramm enthaltene, gültige 16-Bit-Paketlänge (Bytes hinter
  dieser Länge werden als RFC-Padding ignoriert) und eine
  vollständig durchlaufene Attribut-TLV-Kette mit reserviertem Typ-0-Attribut
  und ungültigen Längen als Negativfälle.
- RADIUS-Kandidaten sind UDP/1812 und UDP/1813 sowie die historischen Ports
  UDP/1645 und UDP/1646. Die Ports sind ausschließlich Capture-Hinweise;
  beliebige oder fehlerhafte Payloads erzeugen kein App-Label.
- Der IPv4-/IPv6-AF_PACKET-BPF-Filter nimmt LDAP TCP/UDP und die vier
  RADIUS-UDP-Kandidaten auf. Es wird kein allgemeiner TCP-/UDP-Capture geöffnet.
- Bestehende App-Label-Priorität, `native_dpi_map`, Conntrack-Zähler und
  Aggregation bleiben unverändert. Keine libndpi-Abhängigkeit, kein nDPI-Code
  und keine Signaturtabellen wurden übernommen.

## Regressionstests

- LDAP BindRequest und SearchRequest, positive Message-ID-Grenzen,
  UnbindRequest, optionale Controls mit OID/criticality/value.
- LDAP-Negativtests für unbekannte Operations-Tags, negative Message-ID,
  nicht-minimale BER-ID, abgeschnittene innere TLVs, leere konstruierte
  Operationen, ungültige Controls und ungültige numerische OIDs.
- CLDAP/UDP-Klassifizierung auf Port 389; LDAP/TCP-Klassifizierung nach
  segmentierter Reassembly; LDAP-Payload auf nicht konfigurierten Ports bleibt
  unbekannt.
- RADIUS Access-Request, Response und Dynamic-Authorization-Code sowie
  Negativtests für unbekannte Codes, kurze Header, eine deklarierte Länge über
  dem Datagrammende, abgeschnittene/zu kurze Attribute und Typ 0; RFC-konformes
  Padding hinter der deklarierten Paketlänge wird positiv getestet.
- IPv4-/IPv6-BPF-Tests für LDAP TCP/UDP und RADIUS Auth-/Accounting-Ports;
  vorhandene Ablehnung nicht konfigurierter Ports bleibt erhalten.

## Grenzen

- LDAP prüft den BER-/LDAPMessage-Rahmen, Message-ID, Operations-Tags,
  TLV-Grenzen und die optionale Controls-Hülle. Es ist kein vollständiger
  LDAP-Schema-, Search-Filter-, Bind-Mechanismus- oder Attributsemantikparser.
- LDAP über LDAPS/TLS (z. B. TCP/636) wird nicht als Klartext-LDAP erkannt;
  TLS-Metadaten bleiben Aufgabe des bestehenden TLS-/SNI-Pfads.
- RADIUS wird in diesem Schritt nur als UDP-Protokollfamilie erkannt. RADIUS
  über TLS/DTLS und TCP-Framing sind nicht implementiert. Attribute werden
  strukturell begrenzt, aber nicht vollständig nach jeder Attributnummer,
  Vendor-Specific-Unterstruktur oder Policy-Semantik decodiert.
- Netifyd bleibt optionale Vergleichsquelle, bis reale Coverage-,
  False-Positive- und False-Negative-Messungen durchgeführt wurden.
- Weitere Protokollfamilien, vollständige Testsuite, echter OpenWrt-SDK/IPK-
  Build und Router-/NSS/PPE-Hardwareabnahme bleiben offen. Vollständige
  funktionale 1:1-Parität bleibt verbindliches Ziel.

## Verifikation in dieser Arbeitsumgebung

- Gezielte LDAP-/RADIUS-Parser- und Klassifizierungstests: PASS.
- IPv4-/IPv6-AF_PACKET-BPF-Kandidatentests: PASS.
- Gesamte native-DPI-/Capture-BPF-Testgruppe (`go test ./internal/traffic
  -run 'TestNativeDPI|TestNativeCaptureBPF' -count=1`): PASS.
- Dieselbe gezielte Testgruppe mit `-race`: PASS.
- Testkompilierung aller Pakete (`go test ./... -run '^$'`): PASS.
- `go vet ./...`, `go build ./...` und `go mod verify`: PASS.
- Statische Linux-Cross-Builds: AMD64, ARM64, ARMv7 (`GOARM=7`) und
  MIPSLE (`GOMIPS=softfloat`): PASS.
- OpenWrt-Rezept-/Layoutprüfung sowie Legacy-Go-, versionierte-Go- und
  R7800-ARMv7-Build-Mocks: PASS. Der Mock erzeugt ausdrücklich kein IPK.
- R7800-SDK-Helfermock (Feed-Pins, SDK-Zielprüfung, IPK-Erkennung,
  Bereinigung/Wiederherstellung): PASS.
- Vollständige Laufzeittestsuite, echter OpenWrt-SDK/IPK-Build und
  Hardwareabnahme: weiterhin offen und nicht als bestanden ausgewiesen.
