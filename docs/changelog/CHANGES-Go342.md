# Go342 - nDPI-4.6-TLS-Zertifikatsrisiken

Die sichtbaren Zertifikate des TLS-Serverhandshakes werden jetzt auf die in
nDPI 4.6 definierten Zertifikatsrisiken ausgewertet:

- selbstsigniertes Zertifikat,
- abgelaufenes oder noch nicht gültiges Zertifikat,
- Zertifikat läuft in maximal 30 Tagen ab,
- Gültigkeitsdauer länger als 398 Tage,
- SNI/Hostname stimmt nicht mit SAN/CN überein,
- MD5- oder SHA1-signiertes Zertifikat.

Implementierung:
- `ndpiTLSLeafCertificate()` extrahiert das erste DER-Zertifikat aus vollständigen
  TLS-Certificate-Handshake-Datensätzen.
- `ndpiTLSCertificateRiskBits()` verwendet `crypto/x509` und die vorhandene
  SNI-/Hostname-Information.
- Der native TLS-Extra-Packet-Pfad wertet Zertifikatspakete serverseitig aus
  und veröffentlicht alle gefundenen Risikobits auf beiden Tuple-Richtungen.
- QUIC-ServerHello-Werte speichern den ausgewählten Cipher ebenfalls und setzen
  `TLS_WEAK_CIPHER`, wenn der Cipher zur nDPI-Weak-Cipher-Liste gehört.

Zertifikatskette, vollständige Trust-Store-Validierung und QUIC-Certificate-
Handling bleiben außerhalb dieser Stufe. Zertifikats-Tests decken
Self-Signed, Hostname-Mismatch, Ablauf, lange Gültigkeit, SHA1 und beide
Flow-Richtungen ab.
