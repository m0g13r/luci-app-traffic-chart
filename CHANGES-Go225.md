# Go225 – `trafficchart-v6prefixes`: awk-Algorithmus wörtlich portiert

`ipv6LANPrefixPattern()` ersetzte bisher den Routen-Parser des Skripts durch
`netip` und verwarf alles, was nicht strikt gueltig ist. Das Skript ist dagegen
bewusst tolerant. Go225 uebersetzt den awk-Block des unveraenderten
`trafficchart-v6prefixes` wörtlich nach Go (`awkRoutePrefixPattern`,
`awkNibbleClass`).

## Abweichungen, die damit entfallen

1. **Keine Deduplizierung.** Das Skript druckt ein Muster je passender Route;
   nichts entfernt Wiederholungen (dasselbe Praefix steht oft einmal je
   Route-Protokoll). Go dedupliziert.
2. **Routenfilter auf dem Text.** `$1 ~ /^[23]/` prueft das erste Feld als Text,
   nicht die geparste Adresse (`2::/16`, `20::/16` passieren, obwohl ausserhalb
   `2000::/3`); `!/^default/` prueft die ganze Zeile.
3. **Toleranter Adress-Parser.** Gruppen laenger als vier Zeichen (nur links mit
   Nullen aufgefuellt), unkomprimierte Kurzformen (fehlende Gruppen werden
   `0000` nach den vorhandenen), Nicht-Hex-Zeichen (`20x1`), mehr als 8 Gruppen
   oder mehr als ein `::` (verworfen).
4. **Maske mit awk-Zahlensemantik.** `parts[2] + 0` ("64abc" -> 64, "abc" -> 0,
   "64.5" gebrochen), Maske `<= 0` verworfen, `> 128` auf 128 begrenzt, kein `/len`
   oder mehr als ein `/` -> 128. Teil-Nibble-Klassen auch fuer gebrochene Bits;
   ein Nicht-Hex-Zeichen ergibt `dv = -1` wie `index(...) - 1`.

Die bisherigen Funktionen `parseLegacyIPv6RoutePrefix` und `prefixRegex` bleiben
fuer ihre eigenen Tests erhalten, werden aber vom Helfer nicht mehr benutzt. Der
einzige Aufrufer (`aggregate.go`) kompiliert das Ergebnis als Regex; Wiederholungen
aendern die Treffermenge nicht.

## Test

Neu: `v6prefix_seed_e2e_parity_test.go`, 120 Seeds mit je 20-50 Zufallsrouten
(Masken 0-255, `::` an beliebiger Stelle, Gross-/Kleinschreibung, fehlende
Maske, fehlendes Geraet, `dev` als letztes Token, LAN- und WAN-Geraete,
Nicht-Global-Zeichen, kaputte Adressen). Das unveraenderte Skript laeuft unter
`/bin/sh` mit BusyBox-Werkzeugen (awk, tr, sed, ...) im `PATH` und einem `ip`-Stub;
Go vergleicht Byte fuer Byte.

Hinweis zur Pruefumgebung: BusyBox-ash bevorzugt das eigene `ip`-Applet vor einem
`PATH`-Stub, deshalb laeuft das Skript unter dash. Der Test entfernt ausserdem den
`ip`-Symlink vor dem Schreiben des Stubs, sonst wuerde `WriteFile` durch den Symlink
das BusyBox-Binary ueberschreiben.

## Verifikation

- `v6prefix_seed_e2e_parity_test` (120 Seeds), `gofmt`, `go vet` (amd64, arm,
  mipsle, arm64): bestanden.
- Gesamtsuite: alles bestanden bis auf sechs Tests, die in der Pruefumgebung
  **identisch auf dem unveraenderten Go224** scheitern:
  `TestAggregatorSeedPersistenceRestoreMatchesShippedTrafficchartAggUnderBusyBox`,
  `TestDomainDownloaderFallbackAndRetryOrder`,
  `TestDomainDownloaderInvalidRetryCountWithoutToolsMatchesShippedShell`,
  `TestDomainDownloaderFailureDiagnosticsMatchShippedShell`,
  `TestDomainAssetDownloaderFailureDiagnosticsMatchShippedShell`,
  `TestDomainUpdaterInvalidFetchTriesAbortMatchesShippedShell`. Ursache nicht
  untersucht; Hinweise: Persistenz-Ziele unter `/tmp/mnt` sind dort kein echter
  Mount, die Shell-Texte stammen aus einer anderen BusyBox/ash-Version
  (Ubuntu 1.36.1). Diese sechs sind nicht als bestanden ausgewiesen.

## Nicht abgedeckt

`uci`-/`ubus`-/`jsonfilter`-Zweige der WAN-Erkennung (die bestehenden
Referenztests decken feste Szenarien ab, der Seed-Test laeuft ohne diese Werkzeuge);
echte OpenWrt-`ip`-Ausgaben. Keine vollstaendige 1:1-Paritaet behauptet.
