# Go177 – TC-Topologie-Fixturefilter mit AWK-Feldtrennung

Die textuellen Fixture-/Override-Reader fuer TC-Klassen und -Filter verwendeten
`strings.Fields` sowie `strings.TrimSpace`. Damit wurden Unicode-Whitespace-Zeichen
wie NBSP als Feldtrenner behandelt, obwohl die vom Port nachgebildete BusyBox-
AWK-Default-FS-Semantik hier nur ASCII-Leerzeichen und Tabulatoren trennt.
Ausserdem entfernte `TrimSpace` vorangestellte Zeichen, die nicht zur
ASCII-Einrueckung gehoeren.

Beide Filter verwenden jetzt `awkFields()` und entfernen vor dem Erkennen des
Datensatzpraefixes nur fuehrende ASCII-Leerzeichen/Tabulatoren. Die vorhandenen
Feldgrenzen (insbesondere das Ende der Action-Liste vor dem `mirred`-`egress`)
bleiben unveraendert.

`TestTCTextFixtureFiltersUseAWKFieldSeparators` prueft Klassen- und Filter-
Fixtures mit ASCII-Space, Tab und NBSP. NBSP darf `dev`/`ingress` nicht in
separate Felder zerlegen; Tab bleibt ein gueltiger AWK-Feldtrenner.

Verifiziert: gezielter TC-Topologie-/Filtertest und neuer Regressionstest
bestanden. Ein breiter `internal/traffic`-Lauf ueberschritt das aeussere
Zeitlimit; daher wird weder die vollstaendige Paketsuite noch die Gesamtsuite
als bestanden ausgewiesen. Reale OpenWrt-/Kernel-/NSS-Hardwareparitaet bleibt
offen.
