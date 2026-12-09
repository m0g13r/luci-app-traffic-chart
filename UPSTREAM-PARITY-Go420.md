# Upstream-Parität Go420 – TLS-ALPN/SNI-Mismatch

Go420 portiert die Setzbedingung aus dem aktuellen nDPI-Entwicklungszweig `src/lib/protocols/tls.c` am Ende der ClientHello-Analyse.

Referenzverhalten:

1. Der Flow muss ohne gespeicherten `host_server_name` sein. Ein legacy ESNI-Feld ersetzt keinen sichtbaren Hostnamen und unterdrückt die Missing-SNI-Regel nicht.
2. Die erkannte TLS-Version muss mindestens TLS 1.1 sein.
3. WebRTC-Flows werden in nDPI von dieser Regel ausgenommen.
4. `TLS_NOT_CARRYING_HTTPS` wird bei TLS 1.2+ nur gesetzt, wenn der ALPN-Extension-Pointer `NULL` ist. Eine vorhandene ALPN-Extension mit leerer Protokollliste erzeugt daher nicht dieses Risiko; der separate ALPN-Parser kann die leere Liste weiterhin als ungewöhnlich markieren.
5. Sind ALPN-Protokolle angekündigt, werden die Tokens in einer comma-getrennten 256-Byte-Pufferzeichenfolge gespeichert. Die Sammelbedingung ist `current_length + token_length + 1 < 255`; beim ersten Token, der nicht passt, endet die Sammlung.
6. Die gespeicherte Zeichenfolge wird mit `strtok_r(..., ",", ...)` aufgeteilt. Daher wirkt auch ein Komma innerhalb eines ALPN-Tokens als Trenner. Das erste Zeichen jedes so entstandenen Tokens wird exakt mit dem kleinen Buchstaben `h` verglichen. Bei Treffer setzt nDPI `NDPI_TLS_ALPN_SNI_MISMATCH` zusätzlich zu `NDPI_TLS_MISSING_SNI`.

Im vorhandenen Go-DPI-Pfad folgt die Missing-SNI-Erkennung jetzt dem fehlenden sichtbaren SNI und wird nicht mehr allein durch eine legacy-ESNI-Extension unterdrückt. Die ALPN/SNI-Regel wird in denselben Missing-SNI-Zweig aufgenommen. Der Parser bildet dieselbe comma-getrennte Zeichenfolge mit derselben 255-Byte-Sammelgrenze und prüft anschließend die Tokens aus der String-Aufteilung. Die Bedingung ist bewusst case-sensitive und verwendet keine Protokollnamen-Allowlist. Der Parser unterscheidet „ALPN-Extension fehlt“ von „ALPN-Extension ist vorhanden, aber leer“: Nur der erste Fall erfüllt nDPIs `advertised_alpns == NULL`-Prüfung für `TLS_NOT_CARRYING_HTTPS`. Der native Pfad, der diese Parserfunktion aufruft, ist TCP/TLS; WebRTC-/DTLS-/QUIC-Semantik ist nicht Gegenstand dieses Schritts. Ein legacy ESNI ohne sichtbares SNI erfüllt weiterhin die Missing-SNI-Bedingung nicht weg.

`NDPI_TLS_ALPN_SNI_MISMATCH` war bereits als nDPI-Bit und Score in `ndpi_risks.go` registriert. Für diese Kennung ist keine verifizierte Netify-Risk-ID hinterlegt; `netifyRiskNone` bleibt deshalb erhalten.

Quellen:

- Aktueller nDPI-Dev TLS-Parser, ClientHello-ALPN-Aufbereitung und finale Missing-SNI-Prüfung: `tls.c`, insbesondere die Abschnitte `application_layer_protocol_negotiation` und `Add check for missing SNI` (Zeilenbereich 3297–3350 und 3551–3582 im geprüften Stand).
- nDPI Flow-Risk-Dokumentation: `NDPI_TLS_ALPN_SNI_MISMATCH`, Beschreibung der inkonsistenten ALPN/SNI-Kombination und Beispiel HTTP/2 ohne SNI.

Diese Portierung ergänzt eine einzelne, klar definierte TLS-Risikoregel. Sie ist kein Nachweis vollständiger nDPI- oder Netify-Agent-Parität.
