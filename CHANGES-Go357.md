# Go357 – LINE Call und RTP-Koexistenz

Portiert den generischen nDPI-4.14-UDP-Heuristikpfad für LINE Call: vier
fortlaufend nummerierte Pakete je Richtung, unterschiedliche Startwerte und
die dazugehörige Netify-ID 310. Die RTP-Erkennung wird bei mindestens zwei
LINE-Kandidaten pro Richtung wie in nDPI aufgeschoben. Die Netify-ID ist durch
den veröffentlichten Protokollkatalog belegt; LINE-IP/ASN-spezifische
Signaturen bleiben mangels entsprechender IP-Vermutung im Go-Pfad unportiert.

Gezielte Regressionen prüfen die Erkennung, den gleichen Basiswert als
Ausschluss und das Aufschieben der RTP-Bestätigung. EpicGames bleibt offen.
