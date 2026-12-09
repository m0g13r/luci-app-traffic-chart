# Paritätsmatrix Go380 – nDPI-4.6 verschlüsselte IRC-Erkennung

| nDPI-4.6-Bereich | Go380-Portierung | Grenze |
|---|---|---|
| `1460,1460,1176` | Clientpakete in einer Richtung, dann 4-Byte-Gegenantwort `4096` oder `8192` | Paketgrößen-Fingerprint, kein TLS-Inhaltsparser |
| `1448,1448,1200` | Clientpakete in einer Richtung, dann 4-Byte-Gegenantwort `4096` oder `8192` | Verwendet den gemeinsamen `irc0x1000Full`-Flowzustand |
| Einzelgrößen | `1380→1380/2760`, `1200→1200/2400`, `1024→1024/2048`, `1248→1248/2496` | Exakte vier Byte Antwort und Gegenrichtung erforderlich |
| Lange Folge 1 | Fünf `1448`-Payloads, dann `952`, Gegenantwort `8192` | Flow-lokale Stage-/Direction-Zustände |
| Lange Folge 2 | `1024,1448,1448,1200,1448,600`, Gegenantwort `7168` | Flow-lokale Stage-/Direction-Zustände |
| Alternative Folge | `1024,1380`, Gegenantwort `2404` | Flow-lokale Stage-/Direction-Zustände |
| Reihenfolge | Läuft vor dem Klartext-IRC-Parser; erfolgreiche Zwischenschritte konsumieren das Paket | Wie `ndpi_search_irc_ssl_detect_ninety_percent_but_very_fast()` |
| Klassifizierung | Der gültige Abschluss setzt `IRC` und nutzt den bestehenden Flow-Publish-Pfad | Kein zusätzliches TLS-/DCC-Metadatenmodell |
| Verifikation | Gezielte Tests aller Sequenzen, Antwortwerte/Richtungen, IRC-Flow-Integration | Kein Routertest und keine Routerinstallation |

Referenz: `src/lib/protocols/irc.c` aus nDPI 4.6, Funktion
`ndpi_search_irc_ssl_detect_ninety_percent_but_very_fast()`.

## Noch offen

Vollständige IRC-Parität einschließlich DCC-SEND/CHAT-Metadaten, aller
Nachrichtenpfade und nDPI-Adapter-/Extra-Packet-Lebensdauer ist nicht erreicht.
