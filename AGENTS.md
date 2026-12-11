## Agent skills

### Issue tracker

Issues are local markdown files under `.scratch/<feature>/`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root. The scanner-pack and executable-adapter contract is `docs/scanners.md`.

### Conventions

scanparse follows the chainable-tools convention: `../../conventions/chainable-tools.md`. Its record IO mirrors report's plugin protocol (`../report/docs/plugin-protocol.md`).

### Real scans

Real `.nessus` files are client data: never commit, copy into the repo, or quote them. Test fixtures are hand-written.
