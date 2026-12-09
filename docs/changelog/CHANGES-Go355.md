# Go355 – HTTP query SQLi risk

The HTTP URL validator now checks each decoded query value for XSS and then
SQL injection, stopping at the first positive result, before applying the
literal `..` fallback. XSS continues to use the repository's existing HTML5
classifier. SQLi uses the pure-Go `github.com/corazawaf/libinjection-go`
v0.2.2 implementation; it adds no CGO or runtime executable requirement.

Regression coverage includes encoded SQLi and benign/malformed values,
classifier order across parameters, XSS-before-SQLi precedence within one
value, the HTTP message risk bit, both `dpi.map` tuple directions, and Netify
risk ID/score output. The pinned dependency's own tests also pass. The
dependency is Go 1.17-compatible and BSD-3-Clause; the notice is in
`go/THIRD_PARTY_NOTICES.md`.

This closes the missing SQLi classifier stage, but does not claim exhaustive
bit-for-bit equivalence with every nDPI 4.6 libinjection corpus or the optional
PCRE RCE classifier.
