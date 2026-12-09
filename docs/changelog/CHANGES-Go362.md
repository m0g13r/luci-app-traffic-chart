# Go362 – Truphone XMPP refinement

nDPI 4.14's Jabber dissector refines an XML stream to TruPhone when its opening
stream packet contains either `='im.truphone.com'` or
`="im.truphone.com"` after byte 13. The Go detector now preserves the generic
XMPP result otherwise and publishes TruPhone using the verified Netify and
nDPI detector ID 101, with an independent `TRUPHONE` policy selector.

The stream namespace search now follows nDPI's byte-13 search offset. This
remains packet-oriented; TCP segment reassembly is not added.
