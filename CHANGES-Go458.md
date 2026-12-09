# Go458 – Jahres-History: Bucket-Retention korrekt erklären

Paketversion: `1.2.1-r13`.

## Audit-Befund

`hist_day_keep` begrenzt die Anzahl gespeicherter Datensätze in `history_1d.json`,
nicht die Zahl der Kalendertage. Ein sauberer Daemon-Stopp schreibt einen
Teil-Tages-Bucket. Mehrere Neustarts innerhalb eines Tages verbrauchen deshalb
mehrere Retention-Einträge.

Die LuCI-Hilfe bezeichnete den Standardwert 400 bisher als „400 days“. Das ist
nur bei maximal einem Bucket pro Kalendertag zutreffend. Die Formulierung ist
jetzt korrigiert und weist ausdrücklich auf Teil-Tages-Buckets hin. Das Verhalten
der Retention selbst wurde in dieser Lieferung nicht geändert.

## Messung am bereitgestellten Routerbestand

- 115 Datensätze über 20,2469 Tage.
- Durchschnitt: rund 5,68 Datensätze pro Kalendertag.
- Bei gleichbleibender Häufigkeit entspräche ein Limit von 400 Datensätzen nur
  ungefähr 70,4 Kalendertagen.
- Die UI lädt derzeit höchstens 1.600 Bucket-Datensätze pro Tier.

Der aktuelle Upload enthält 115 Datensätze und hat damit das 400er-Limit noch
nicht erreicht. Die Verkürzung ist eine aus dem beobachteten Datensatz-Durchsatz
abgeleitete zukünftige Auswirkung, kein Nachweis bereits verworfener Zeilen.

## Noch offen

Eine robuste Produktkorrektur sollte die Jahres-Retention nach Kalenderzeit
begrenzen und die Anzahl möglicher Teil-Buckets separat sicher begrenzen. Eine
willkürliche Erhöhung auf mehrere tausend Datensätze würde bei den bis zu 1.024
Identitäten pro Tages-Bucket die RAM-/Flash-Belegung stark erhöhen. Deshalb
wurde in Go458 keine Laufzeit-Retention geändert.

## Paket-/Versionskonsistenz

Die Paketprüfung fand bei der Erstellung zunächst eine Versionsabweichung:
`PKG_RELEASE` war bereits 13, die zentrale Datei `VERSION` enthielt aber noch
`1.2.1-r12`. Das wurde vor der Auslieferung korrigiert. `VERSION`,
`PKG_RELEASE`, README und Paketprüfer melden jetzt einheitlich
`1.2.1-r13` / Go458.
