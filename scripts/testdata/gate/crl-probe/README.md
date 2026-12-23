# Native Dovecot CRL probe

The fixture runs the template's Dovecot image (`nuntius-dovecot`) through the
real edge passthrough and store ingress. Keys, anchors, CRLs and user mail are generated
at runtime. `ssl_client_require_valid_cert = yes` enables server certificate
validation. Dovecot 2.4.5 has no client-specific CRL enforcement setting in
`doveconf -d`; `ssl_server_require_crl` governs its server side.

A uses a current good list, B a current list revoking the store gate, C an
expired list, and D no list. The harness records IMAP and LMTP replies, TLS
logs and store-side sessions. Only no store session plus IMAP
`NO [UNAVAILABLE]` and LMTP 4xx in all B–D is “fails closed”. Outcomes must
be measured and pinned in `expected.tsv` before this part is complete.

The earlier all-accepted B–D observations are invalid: publication reused A's
read-only CA file after failed copies. The corrected harness atomically replaces
and compares the installed bytes before every start, and records IMAP and LMTP
store sessions separately. Corrected native amd64 and arm64 measurements in
CI43973039267, head
18d3e3c, find all four cases accepted with both store sessions present.
`expected.tsv` pins those corrected observations. The run separately exposed
a control TLS probe defect; it is not a passing full-matrix baseline. The
accepted risk and its restrictions remain in architecture section4.

The Lua `nopassword` result belongs only to this isolated synthetic LMTP
lookup. It is forbidden on the production edge auth socket and supplies no
evidence for production SASL/submission authentication. The separate
`auth_password_verify` checks the synthetic password. Neither this fixture
nor gate-probe is copied by a production Dockerfile or release bundle.
