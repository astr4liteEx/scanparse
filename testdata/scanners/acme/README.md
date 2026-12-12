# Acme Scanner proof pack

This directory is a hand-written proof for the declarative scanner-pack
schema. `Acme Scan` is invented; the host names use `example.test` and the
addresses use the documentation range `192.0.2.0/24`. No real scan is stored
here.

The XML export has one `AcmeScan` root, a `hosts/host` list with `name` and
`address` attributes, and a `findings/finding` list. The pack maps findings to
shared `observation` records and hosts to shared `host` records. The fixture
input and its golden records are replayed by `scanparse scanners validate`.
