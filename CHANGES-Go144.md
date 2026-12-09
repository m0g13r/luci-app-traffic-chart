# Go144 – OpenWrt-Startup- und Shell-Parität

Basis: Go143. Dieser Schritt schließt die vier im Go143-Arbeitsstand explizit
markierten Abweichungen zwischen dem Go-Backend und dem ausgelieferten
OpenWrt-/BusyBox-Verhalten.

Änderungen:

- `service_init.go`: `uciBool()` bildet `get_bool()` aus OpenWrt
  `lib/functions.sh` wortgetreu ab. Die Werte sind case-sensitiv; führende und
  nachgestellte Whitespaces werden nicht entfernt. Unbekannte Werte verwenden
  den übergebenen Default.
- `config.go`: `loadGlobalUCI()` wählt die Sektion ausschließlich über ihren
  Namen `global`, unabhängig vom UCI-Sektionstyp. Das entspricht
  `config_get`/`config_get_bool`, die in rc.common den Abschnitt über den
  Abschnittsnamen adressieren.
- `service_init.go` und `appstream.go`: die Socket-Namensregeln lassen jetzt
  auch `.sock` zu. Das Shell-Pattern `/var/run/netifyd/*.sock` mit der folgenden
  Zeichenklassenprüfung erlaubt einen leeren Teil vor `.sock`.
- `service_init.go`: Runtime-Map-Bereinigung verweigert Verzeichnisse auch
  dann, wenn sie leer sind. `os.Remove()` allein hätte ein leeres Verzeichnis
  entfernt; das Original `rm -f` verweigert Verzeichnisse. `Lstat` sorgt dafür,
  dass Symlinks auf Verzeichnisse weiterhin als Dateieinträge entfernt werden.
- `service_init.go`: `/var/run/trafficchart` wird nur angelegt und auf `0700`
  gesetzt, wenn `dns_names=1` ist. Das Entfernen der App-Maps geschieht vorher;
  fehlende Runtime-Verzeichnisse sind bei `rm -f` unproblematisch.

Neue bzw. erweiterte Regressionstests:

- `TestUCIBoolMatchesOpenWrtGetBoolUnderBusyBox` vergleicht die Go-Auswertung
  für gültige, ungültige, großgeschriebene und whitespace-behaftete Werte direkt
  mit `get_bool()` unter BusyBox `sh`.
- `TestLoadGlobalUCISelectsGlobalBySectionNameNotType` prüft die
  typunabhängige Auswahl der benannten `global`-Sektion.
- `TestValidNetifySocketMatchesBusyBoxShellSelector` vergleicht die Go-Regel
  mit dem Socket-`case` aus `trafficchart-apps`.
- `TestPrepareServiceEmptyAppsMapDirectoryMatchesBusyBoxRMF` prüft leere
  `apps.map`-Verzeichnisse gegen BusyBox `rm -f`.
- Weitere Startup-Tests prüfen die Verzeichnisanlage nur im DNS-Zweig und die
  Socket-Erkennung für `.sock`.

Go144 ist ein weiterer Paritätsschritt, keine Gesamtabnahme. Echte
OpenWrt-/Qualcomm-NSS-Laufzeit- und Hardwaretests, externe Aggregator-Referenz-
Seeds sowie vollständige Kernel-/iproute2-/Qdisc-Matrizen bleiben erforderlich.
