# Go448 – Verifikationsprotokoll

Paketversion: `1.2.1-r3`

## In dieser Build-Umgebung geprüft

- [x] UBUS-Prefix-Lookup mit mehreren DATA-Antworten: exakt passender `OBJPATH` wird ausgewählt.
- [x] WAN-Wait-Ende-zu-Ende-Test: `network.interface` wird aufgerufen, `modem` wird wie im SQM-Original zuerst gematcht, `network.interface.modem status` liefert sofort `192.168.16.2`.
- [x] NSS-Modul-Abhängigkeitsgraph ohne `modules.dep`: `.modinfo depends=` wird aus ELF gelesen; Abhängigkeiten werden vor `nss_ifb` geladen.
- [x] Bestehende `modules.dep`-Tests bleiben erhalten.
- [ ] Vollständige Paketinstallation und Kernelmodulladen auf dem Zielrouter: nicht in dieser Umgebung ausgeführt.

Ein erfolgreicher Test mit künstlichen UBUS-/ELF-Fixtures ersetzt keinen echten Lauf mit den installierten Qualcomm-NSS-Modulen und dem Kernel `6.6.127`.
