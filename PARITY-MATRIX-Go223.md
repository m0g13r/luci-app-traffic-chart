# Paritätsmatrix Go223 – PPPoE-Multi-WAN-Auflösung

| Originalverhalten | Go223-Portierung | Nachweis / Grenze |
|---|---|---|
| PPPoE-Shadow zuerst anhand des exakten `IFACE_RAW` suchen | separate vollständige Suche nach Raw-Device; VLAN-bereinigtes Device erst danach als Fallback | `TestResolveNSSPPPoEDevicePrefersExactRawDeviceAcrossMultiWANList` |
| PPPoE-Shadow in nftables-Interfacegruppe übernehmen | ausgewählter L3-Device-Name fließt in `nssQoSConfigFromOptions()` und `buildNSSQoSNFT()` | Regressionstest prüft richtige und falsche PPPoE-Shadow-Namen im erzeugten Regelwerk |

Fokussierte PPPoE-/Logical-Interface-/NSS-QoS-Tests bestehen. Race-Lauf,
vollständige Laufzeittestsuite und reale Multi-WAN-/PPPoE-/NSS-/PPE-Hardware-
Abnahme bleiben offen. Details: `CHANGES-Go223.md`.

---

