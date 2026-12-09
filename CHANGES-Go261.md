# Go261 – Zielversion BusyBox 1.36.1 und Test-BusyBox-Schutz

## awk-Standardtrenner (BusyBox 1.36.1)

Die Dokumentation legt als Ziel OpenWrt 24.10 mit BusyBox v1.36.1 fest, `awkDefaultFSSpace`
bildete aber das Verhalten von v1.37.0 ab (CR/VT/FF bleiben im Feld). BusyBox v1.36.1 trennt
Felder bei jedem `isspace()`-Byte der C-Locale; gemessen: Leerzeichen, Tab, CR, FF und VT
trennen, NBSP (U+00A0) und NEL (U+0085) nicht, das Zeilenende beendet den Satz. Go261 stellt
`awkDefaultFSSpace` auf diese Menge um. Das betrifft alle 32 Aufrufer von `awkFields` und
`awkFirstField`, u. a. `firstTCConfiguredRateToken`, die Mount-/Fstab-Auswertung und die
RDNS-PTR-Pruefung.

Tests: Die Sonden `busyBoxAWKDefaultFSSplitsCRVT` in `awk_fields_parity_test.go` und
`rdns_reference_test.go` sind umgekehrt (die CR/VT-Fixtures laufen jetzt gegen ein
v1.36.1-awk und werden nur gegen ein v1.37.0-awk uebersprungen);
`TestAWKDefaultFieldSeparatorMatchesBusyBox` erwartet die v1.36.1-Felder.

## fetch_note und NUL

`fetch_note()` fuehrt `tr | grep -v blank | tail -n 2 | tr | cut`. Das vanilla BusyBox 1.36.1
beendet in `grep` einen Datensatz auch an NUL. `domainFetchNote` behandelt NUL deshalb wie LF
und entfernt die Nachbildung des Ubuntu-Verhaltens (`cut -c` machte NUL zu Umbruch).

## Test-BusyBox zerstoert

`rpcMutationHarness.newRoot` legt `bin/busybox` als Hardlink auf die gemeinsame Test-BusyBox
und `bin/<applet>` als Symlinks darauf an. Mehrere Tests schrieben danach Stubs per
`os.WriteFile` nach `bin/{curl,flock,jsonfilter,mv,logger,chmod}`; fuer BusyBox-Applets
(`flock`, `mv`, `logger`, `chmod`) folgt `WriteFile` dem Symlink und ueberschreibt die
gemeinsame Binary (danach ein 65-Byte-Shellskript; im Chroot `Too many levels of symbolic
links`). In `domains_update_e2e_linux_test.go` wird das Ziel jetzt vor dem Schreiben mit
`os.Remove` geloest (sieben Stellen).

`scripts/build-test-busybox.sh` baut zusaetzlich ohne `ASH_SLEEP` und `ASH_HELP`, wie OpenWrt
23.05 (`BUSYBOX_DEFAULT_ASH_SLEEP`/`_ASH_HELP` = n); mit dem `defconfig`-Wert ist `sleep` ein
ash-Builtin und ein `sleep`-Stub im `PATH` wird uebergangen.

## Nicht abgedeckt

Weitere Tests mit demselben Muster (`WriteFile` in ein Verzeichnis mit Applet-Symlinks)
ausserhalb der durchsuchten Dateien. Ein mechanischer Schutz (Kopie statt Hardlink in
`newRoot`) wurde nicht eingefuehrt. Keine vollstaendige 1:1-Paritaet behauptet.
