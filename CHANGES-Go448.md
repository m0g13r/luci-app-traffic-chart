# Go448 – NSS/SQM UBUS- und Kernelmodulkorrektur

Paketversion: `1.2.1-r3`.

## Behobene Regressionen

- Der native UBUS-Client behandelt `UBUS_MSG_LOOKUP` als Prefix-Suche. Jede DATA-Antwort wird separat aufbewahrt; für den Methodenaufruf wird die Antwort mit exakt passendem `UBUS_ATTR_OBJPATH` gewählt. Dadurch wird bei `network.interface` nicht länger die Objekt-ID eines untergeordneten Interfaces (`network.interface.modem`, `network.interface.wan` usw.) als ID des Elternobjekts verwendet.
- Der NSS-Modullader benötigt keine standardisierte `modules.dep`-Datei mehr, wenn OpenWrt diese nicht bereitstellt. Er scannt Kernelmoduldateien, liest `depends=` aus ELF `.modinfo`, baut den Abhängigkeitsgraphen auf und lädt Abhängigkeiten vor `nss_ifb` über den `init_module`-Systemaufruf. `modules.dep.bb` wird nicht fälschlich als `modules.dep` interpretiert.
- Beide Korrekturen bleiben native Go-Implementierungen. Es gibt keinen Rückfall auf Shell-`ubus`, `insmod` oder `modprobe`.

## Regressionstests

- Ein UBUS-Test liefert mehrere Prefix-Treffer für `network.interface` und prüft, dass die ID des exakt passenden Elternobjekts aufgerufen wird.
- Ein Ende-zu-Ende-Test bildet die Router-Reihenfolge `modem` vor `wan` auf `eth0.7` nach und prüft, dass wie im ursprünglichen SQM-Skript `modem` als erster Treffer verwendet und die vorhandene IPv4-Adresse sofort erkannt wird.
- Ein NSS-Modultest entfernt `modules.dep`, stellt ELF-Moduldateien mit `.modinfo` bereit und prüft die Abhängigkeits- und Lade-Reihenfolge einschließlich `.ko.gz`.

## Verifikationsgrenzen

Die Regressionstests und Cross-Compile-Prüfungen laufen in der Build-Umgebung. Ein echter `init_module`-Load der proprietären Qualcomm-NSS-Module und ein Lauf auf dem Zielrouter sind damit nicht nachgewiesen; diese Schritte müssen auf dem passenden OpenWrt-Gerät ausgeführt werden.
