# Go351 – rDNS-Sort-Paritaet und Capture-Differentialtests

`rdnsMerge` bildet jetzt die BusyBox-`sort -n`-Schluesselbildung nach: Der
aus AWK ausgegebene numerische Praefix wird in einem 32-Bit-unsigned-Wert
akkumuliert. Dadurch bleiben auch exponent-formattierte AWK-Zahlen und
ueberlaufende Ablaufzeiten in derselben Reihenfolge wie im Shell-Worker.
Das Zusammenfuehren einer Cache-Datei ohne abschliessenden Zeilenumbruch bleibt
unveraendert und wird weiterhin bytegetreu abgebildet.

Die DNS- und SNI-Shell-Differentialtests lesen bei lokalen BusyBox-Builds, deren
AWK-`system()` erfolgreich zurueckkehrt, ohne `mv` auszufuehren, die letzte
Staging-Datei. Damit pruefen sie den Parser statt faelschlich eine leere
Referenzmap. Diese Ausweichbehandlung verifiziert nicht den Shell-Publish-
Schritt; die Produktions-Publish-Pfade sind davon nicht betroffen.

## Verifikation

Bestanden:

- rDNS-Worker-Differential inklusive AWK-Zahlenrandfall und Cache ohne Newline
- DNS/TCP-Seed- und TCP-Reassembly-Differentialtests gegen die Shell-Ausgabe
- SNI-ClientHello-Seed- und Fragmentablehnungs-Differentialtests
- Capture-Interface- und Kernelzeitstempel-Regressionen

Die vollstaendige `go test ./...`-Suite, OpenWrt-Hardwareverhalten und die
gesamte funktionale 1:1-Paritaet des Projekts bleiben offen.
