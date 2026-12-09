# Go359 – RTP STUN-/DTLS-Ausnahme

Die RTP-Suche bildet jetzt nDPIs `is_stun()`-Rückgabesemantik ab: Ein
Nicht-STUN-Ergebnis erhält den Suchzustand; erkanntes oder ungültiges STUN
setzt RTP/RTCP zurück und schließt die Dissectoren aus. Gültige DTLS-Records
erhalten den Zustand ebenfalls. Der DTLS-Prädikator prüft Record-Typ, Version
und Record-Länge nach nDPI 4.14.

Gezielte Regressionen prüfen die drei STUN-Ergebnisgruppen, DTLS-Grenzen und
den resultierenden RTP-Zustandsübergang.
