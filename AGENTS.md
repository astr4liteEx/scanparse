## Agent skills

### Issue tracker

Issues are local markdown files under `.scratch/<feature>/`. See `docs/agents/issue-tracker.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.

### Conventions

scanparse follows the chainable-tools convention: `../../conventions/chainable-tools.md`. Its record IO mirrors report's plugin protocol (`../report/docs/plugin-protocol.md`).

### Real scans

Real `.nessus` files are client data: never commit, copy into the repo, or quote them. Test fixtures are hand-written.
