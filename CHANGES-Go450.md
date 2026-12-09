# Go450 – OpenWrt blobmsg alignment fix

Paketversion: `1.2.1-r5`. Die History-Top-K-Grenzen aus Go449 bleiben unverändert bei 10 / 12 / 16 / 24.

## Ursache

OpenWrt libubox definiert `BLOBMSG_ALIGN` als 2; `BLOBMSG_PADDING(len)` richtet daher auf `1 << 2` = 4 Bytes aus. Der native Go-UBUS-Client hatte den `blobmsg_hdr`-Namensheader irrtümlich nur auf 2 Bytes ausgerichtet. Bei booleschen `BLOBMSG_TYPE_INT8`-Feldern in `network.interface dump` und `network.interface.<name> status` begann das Lesen dadurch zu früh. Das führte zu `invalid blobmsg int8 length` und ließ den WAN-Check eine vorhandene Adresse als nicht vorhanden behandeln.

## Korrektur

- Encoder und Decoder verwenden jetzt die libubox-konforme 4-Byte-Ausrichtung des blobmsg-Namensheaders.
- Die äußere blob-Attributausrichtung bleibt unverändert bei 4 Bytes.
- Die native Go-UBUS-Implementierung bleibt vollständig in Go; keine `ubus`, `jsonfilter`- oder Shell-Fallbacks.
- Der Go448-Objekt-Lookup und der Go449-History-Top-K-Code bleiben erhalten.

## Regressionstests

- Fest vorgegebene OpenWrt-Wire-Bytes für `up=true` werden korrekt als einzelnes INT8-Byte dekodiert.
- Der Encoder erzeugt für dasselbe Feld bytegenau das OpenWrt-Layout.
- Der UBUS-End-to-End-Test dekodiert `network.interface dump` mit booleschen Statusfeldern und verschachtelten IPv4-Adressarrays und löst `eth0.7` auf `modem` auf.
