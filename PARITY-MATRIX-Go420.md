# DPI-/Build-Paritätsmatrix Go420

| Bereich | Ergebnis | Grenze |
|---|---|---|
| `NDPI_TLS_ALPN_SNI_MISMATCH` | Wird zusätzlich zu `TLS_MISSING_SNI` gesetzt, wenn ein ALPN-Token mit kleinem `h` beginnt und sichtbares SNI fehlt | nDPI-Heuristik, keine ALPN-Allowlist |
| ALPN fehlt vs. leer | `TLS_NOT_CARRYING_HTTPS` nur wenn die ALPN-Extension fehlt; leere Extension zählt als vorhanden und kann `TLS_UNCOMMON_ALPN` auslösen | Entspricht nDPIs Pointer-Prüfung `advertised_alpns == NULL` |
| Legacy ESNI ohne sichtbares SNI | ESNI allein unterdrückt `TLS_MISSING_SNI` nicht | Sichtbarer Hostname ist maßgeblich |
| ALPN-Tokens | Alle Protokollnamen der ersten ALPN-Extension werden in Reihenfolge geprüft | Keine Auswertung späterer ALPN-Extensions |
| Groß-/Kleinschreibung | Exakter erster Bytevergleich auf kleines `h` in der comma-getrennten Liste | `H2` markiert nicht |
| Risikobitmap | Bereits vorhandenes Bit und Severity/Score werden verwendet | Netify-Risk-ID bleibt `None` |
| Flow-Veröffentlichung | Integrationstest prüft `TLS_MISSING_SNI` + `TLS_ALPN_SNI_MISMATCH` in beiden Tuple-Richtungen | Native TCP/TLS-Pfad |
| Vorgängerregel | TLS-1.3-`NON_PQC_FLOW` aus Go419 bleibt enthalten | Nur sichtbare finale ServerHello-Key-Share; HRR allein beendet die Prüfung nicht |

## Regressionen

- `h2` ohne SNI setzt beide Risiken.
- Ein HTTP-artiges ALPN an späterer Position wird ebenfalls erkannt.
- Vorhandenes SNI verhindert das Mismatch-Risiko.
- Nicht-HTTP-artiges ALPN, großgeschriebenes `H`, keine ALPN-Extension, leere ALPN-Extension und TLS 1.0 erzeugen kein Mismatch-Risiko; fehlend und leer unterscheiden sich beim `TLS_NOT_CARRYING_HTTPS`-Bit.
- Die Integration veröffentlicht beide erwarteten Bits für Client- und Server-Tuple.

## Übergreifende Release-Grenzen

Die Go420-Abnahme gilt für die beschriebenen TLS-Risikoregeln und die angegebenen Tests. Vollständige nDPI-/Netify-Agent-Parität, Vollsuite, die gesamte OpenWrt-Architekturmatrix, SDK/IPK-Build und Live-Router-Test sind nicht abgenommen.
