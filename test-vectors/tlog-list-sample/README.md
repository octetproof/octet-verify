# Browser log: a sample `list` leaf (TEST ONLY)

A `list` leaf from a throwaway test log, made by octet's browser team so the
verifier could support the kind before the first one enters the production log.
Every key here is a test key; this is **not** `log.octetproof.com/browser` and
holds no partner data.

- `bundle.json`: the inclusion bundle for leaf 2 of a 4-leaf log, origin
  `example.com/octet-tlog-TEST-ONLY`. The leaf is
  `{"env":"test","list":"revocations","seq":0,"sha256":…}`.
- `log.TEST.vkey`, `witness.TEST.vkey`, `witness-list.TEST.json`: the log key and
  the one witness (quorum 1) that cosigned the checkpoint.
- `revocations.TEST.jws`: the stand-in signed list (ES256). It ends in a newline
  on purpose: the leaf's `sha256` is over the JWS with leading and trailing ASCII
  whitespace removed. It has expired; its signature still verifies.
- `list-key.TEST.jwk.json`: the public key for that signature.
- `expected.json`: the decoded entry and the hash rule, as data.
- `SHA256SUMS`: over the files above as received.

`tests/tlog_vectors.rs` (`the_browser_list_sample_verifies`) checks the bundle
with these keys, the decoded entry, the trimmed hash and the JWS signature.
