# Paritätsmatrix Go410

| Bereich | Go410-Stand | Grenze |
|---|---|---|
| Netify-Fallback-Namen | Fallback-IDs gegen den veröffentlichten Netify-Protokollkatalog korrigiert; unbekannte/unaufgeführte IDs bleiben leer | Keine automatische Katalogaktualisierung und keine versionsspezifische API-Abfrage |
| Native Registry ID 15 | XDMCP-Paketdetektor bleibt erhalten; Netify-Ausgabelabel lautet `X-Windows Display` | nDPI-Detektorname und Netify-UI-Label sind unterschiedliche Namensräume |
| Policy-Aliase für ID 15 | `XDMCP`, `X-WINDOWS_DISPLAY`, `X-Windows-Display` und numerisch `15` werden akzeptiert | Mehrteilige Labels mit Leerzeichen werden nicht als einzelner Policy-Token geparst |
| Falsche Fallbacks | Z. B. 114=Microsoft SQL Server, 115=PPTP, 174=Real Time Messaging, 226=Git, 235=CSGO, 244=DTLS | Nicht gelistete bzw. retired IDs werden absichtlich nicht benannt |
| Neue Katalog-ID | Nexon 432 ergänzt; Blizzard 433, LagoFast 434 und GearUP 435 sind in der nativen Registry | Weitere aktuelle Katalog-IDs außerhalb der portierten Registry bleiben ggf. unbekannt |
| Go408/Go409 | Blizzard/WoW UDP Capture sowie OpenFlow-vs-Blizzard-Priorität bleiben unverändert | Kein privilegierter AF_PACKET-Live-Test |
| Tests | Go410 `go test ./... -count=1` vollständig bestanden (196,353 s); Katalog-, Unknown-ID-, Registry- und Policy-Regressionen enthalten | Keine vollständige Live-Parität mit Netify-Agent oder Hardware-Capture |
| Build/Paket | `go build ./...`, `go vet ./...`, statischer ARMv7-Cross-Build und beide OpenWrt-Prüfscripte bestanden | Kein echter OpenWrt-SDK-/IPK-Build und keine Router-/NSS-/Kernel-Abnahme |

Kataloggrundlage: <https://www.netify.ai/documentation/agent/protocols/catalog>.
Die API-Dokumentation beschreibt versionierte Katalogantworten; der Zugriff
auf die Integrator-API erfordert einen API-Schlüssel. Details und Testnachweise
stehen in `CHANGES-Go410.md` und `PORTIERUNGS-AUDIT-Go410.md`.
