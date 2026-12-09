# Go344 – Munin-/collectd-Metadaten

Go344 portiert die in den nDPI-4.14-Dissektoren sichtbaren Munin- und
collectd-Identitätsfelder in den nativen DPI-Pfad:

- Munin-Hostname aus `# munin node at <hostname>\n`.
- collectd-Hostname aus dem HOST-Block mit nDPI-Hostname-Normalisierung.
- collectd-Benutzername aus dem ENCR_AES256-Block; wie im nDPI-Dissector wird
  dieser Block separat behandelt, auf 31 Bytes begrenzt und die
  Hostname-Extraktion dabei übersprungen.
- Die Werte werden für beide Tuple-Richtungen in `dpi.map` geschrieben und
  beim Laden konfliktgeprüft. Flow-JSON enthält `munin_hostname`,
  `collectd_hostname` bzw. `collectd_username`.

Die `dpi.map`-Metadatenmarker `M` und `C` sind protokollspezifisch. Der
bestehende SSH-, Kerberos- und FastCGI-Zeilenaufbau bleibt unverändert.

Gezielte Tests verifizieren die Extraktion, IPv4-Tuple-Richtungen und
`dpi.map`-Roundtrips einschließlich collectd-Username. Eine vollständige
Testsuite, vollständige Netify-Agent-Parität und allgemeine TCP-Reassembly
werden damit nicht beansprucht.
