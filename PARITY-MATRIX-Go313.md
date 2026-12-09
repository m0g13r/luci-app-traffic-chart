# Paritaetsmatrix Go313 – DNS/TCP RST nach Tuple-Reuse

| Bereich | Status | Nachweis / Grenze |
|---|---|---|
| Neues SYN mit anderer ISN ersetzt alte Inkarnation | Verifiziert | Neue `dnsTCPStream`-Instanz fuer dieselbe gerichtete 5-Tupel-ID. |
| Verzoegertes altes RST bei SYN-seen Stream | Verifiziert | RST-Sequenz ungleich `stream.next` wird ignoriert; partieller DNS-Stream bleibt erhalten. |
| RST an exakt erwarteter Sequenz | Verifiziert | Stream wird weiterhin entfernt. |
| Mid-capture Stream ohne beobachtetes SYN | Bestehendes Verhalten | RST wird mangels belastbarer initialer Sequenz weiterhin akzeptiert. |
| IPv4 Tuple-Reuse Ende-zu-Ende | Verifiziert | BusyBox-Textparser und nativer Go-Wire-Pfad erzeugen gleiche `dns.map`-Zeile. |
| IPv6 Tuple-Reuse Ende-zu-Ende | Verifiziert | Derselbe Differentialfall fuer IPv6. |
| Runtime-Abhaengigkeiten / Zielarchitektur | Unveraendert | Direkte OpenWrt-Abhaengigkeiten und `GO_ARCH_DEPENDS` bleiben unveraendert. |
| Altes RST mit zufaellig exakt gleicher Sequenz | Nicht unterscheidbar | Passive Beobachtung enthaelt keine zusaetzliche Inkarnations-ID; exakte Sequenzgleichheit kann nicht als alt erkannt werden. |
| Challenge-ACK / voller TCP-Stack | Nicht implementiert | Der passive Analyzer sendet keine TCP-Steuerpakete. |
| Vollstaendige Testsuite / echte SDK-IPKs / Hardware | Offen | Testkompilierung ueberschritt das Zeitlimit; reale SDK- und Hardwaretests wurden nicht ausgefuehrt. |

## Verifikation Go313

Die tatsaechlich ausgefuehrten Tests und ihre Ergebnisse stehen in
`CHANGES-Go313.md`. Die gezielte DNS-Familie, Build, Vet, beide OpenWrt-
Verifier, der SDK-Orchestrierungs-Mock und der Host-Go-Paket-Build-Mock
bestanden. Die vollstaendige Testkompilierung wurde wegen des Zeitlimits nicht
als bestanden gewertet.
