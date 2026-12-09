# Paritaetsmatrix Go314 – DNS/TCP FIN nach Tuple-Reuse

| Bereich | Status | Nachweis / Grenze |
|---|---|---|
| FIN nach zusammenhaengender Nutzlast | Verifiziert | FIN wird akzeptiert, wenn die FIN-Sequenz exakt `stream.next` entspricht. |
| Verspaetetes FIN aus alter Inkarnation | Verifiziert | Abweichende FIN-Sequenz loescht den SYN-erkannten neuen Stream nicht. |
| FIN vor einer Reassembly-Luecke | Verifiziert | Out-of-Order-Payload bleibt gepuffert; das vorzeitige FIN wird ignoriert. |
| Spaeteres FIN am Receive-Cursor | Verifiziert | FIN an der dann erwarteten Sequenz beendet den Stream. |
| Mid-Capture-Stream ohne beobachtetes SYN | Legacy-Verhalten | FIN beendet weiterhin den Stream mangels belastbarer ISN-Basis. |
| IPv4 Tuple-Reuse Ende-zu-Ende | Verifiziert | BusyBox-Referenz und nativer Go-Wire-Pfad erzeugen dieselbe `dns.map`-Zeile. |
| IPv6 Tuple-Reuse Ende-zu-Ende | Verifiziert | Derselbe Differentialfall fuer IPv6. |
| Zukuenftiges FIN innerhalb des Empfangsfensters | Bewusste Grenze | Ein gueltiges Out-of-Order-FIN und ein altes FIN koennen passiv ununterscheidbar sein; Go ignoriert das FIN. |
| Vollstaendiger TCP-Stack / ACK-Verhalten | Nicht implementiert | Der passive Analyzer sendet keine TCP-Steuerpakete. |
| `go build ./...`, `go vet ./...`, Testpaket-Kompilierung | Verifiziert | Alle drei Befehle bestanden; Testpaket-Kompilierung fuehrt keine Tests aus. |
| OpenWrt-Verifier, Build-/SDK-Mocks | Verifiziert | Layout, Dependency, legacy/versioned Host-Go-Build-Mock und SDK-Mock bestanden. Keine echten IPKs erzeugt. |
| 11-Architektur-Matrix | Teilweise verifiziert | aarch64, arm, i386, i686 bestanden; Lauf beim loongarch64-Selector im 300-s-Zeitlimit beendet. |
| Vollstaendige Testsuite / echte SDK-IPKs / Hardware | Offen | `go test ./...`, realer SDK/IPK-Build und Hardware-/Live-Capture-Tests nicht ausgefuehrt. |

## Verifikation Go314

Die Ergebnisse werden nach Abschluss der Build- und OpenWrt-Gates in
`CHANGES-Go314.md` dokumentiert. Die Runtime-Aenderung betrifft nur das native
DNS/TCP-Stream-Ende; OpenWrt-Zielauswahl und Runtime-Abhaengigkeiten bleiben
unveraendert.
