# Running Exposure (stage 4)

Build and start the service on port 8080 with no manual setup:

```sh
docker build -t exposure-stage-4 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-4
```

Run this from this folder (`stage-4/`). `GET /health` answers `200` once the service is ready.
The operations dashboard is at `GET /dashboard` (for example `http://localhost:8080/dashboard`).
Loading the page needs no token; the page asks for the operations token.

- `PORT` sets the listening port (default `8080`).
- State is kept in `/data`, a declared volume, so it survives a restart of the container
  (`docker restart` or a kill), including one that gives the process no chance to shut
  down. That includes the history that reads of the past (`as_of`) and of what was known
  (`known`) need. To keep it across *new* containers as well, add `-v exposure-data:/data`.
- `PLANNER=baseline` switches the planner to the Stage 4 spec's starting policy (Stage 3's,
  with exposures accepted on the plan's day left off). That is only for comparing quarter
  losses. The default is the service's own planner.
- `POST /_test/import` also accepts a Stage 3, Stage 2 or Stage 1 export (format versions 3,
  2 and 1). Stage 2 and Stage 1 releases require nothing, Stage 1 packages become `plain`
  packages, and stored retries replay unchanged. After an import of a Stage 2 or Stage 1
  document, `as_of` must be at least the highest day the document records. After an import
  of any earlier stage's document, a scan dated before that day is `409 stale_time`, and
  `known` must be at least that day. Exposures in a document are compared as a set, so an
  earlier stage's export imports whatever the order of its closed exposures.

## Tests

Standard library only, Python 3.12 or later, from this folder:

```sh
python -m unittest discover -s tests -p "test_*.py"
```

The tests start the service as a child process on a free port with a temporary data
folder. They cover:
- validation, the order of checks, days, exposures and paging, plans, and retries;
- the four version ecosystems (`test_versions.py`);
- ecosystems, yanks, freezes, slots, and the dashboard's headers (`test_stage2.py`);
- `requires`, `via`, and `as_of`: its parsing and checking order, and reads of every past
  day compared with a service that was only sent the requests up to that day, before and
  after a kill (`test_stage3.py`);
- amendments and withdrawals, exploits flagged with `since`, late scans, `known` (its
  parsing and checking order), acceptances, and upgrades that fail. Reads with every
  `(as_of, known)` pair are compared with a service that was only sent the requests
  accepted before the first one dated after `known`, before and after a kill
  (`test_stage4.py`);
- the planner: rules 3 and 4 with requirements, the closing-set search against brute force,
  and the starting policy against a slow version written from the spec's words
  (`test_planner.py`);
- a kill with no shutdown;
- export and import, including forged documents;
- Stage 3, Stage 2 and Stage 1 exports imported here, with every stored retry replayed byte
  for byte, the `as_of` and late-scan lower bounds, and a Stage 3 export taken under one
  hash seed imported under another (`test_upgrade.py`; it runs `../stage-3`, `../stage-2`
  and `../stage-1` unchanged, so those folders must sit beside this one);
- 50 requests in flight at the spec's data volume, reads of the past among them; the same
  with a plan built to make rule 4's search hard; and the same over sixteen days of
  amendments, withdrawals and late scans, with `known` reads and late scans among the 50
  (`test_load.py`). The first two assert the slowest request answers within 0.8 s, a
  margin under the spec's 1 s. The third asserts the spec's 1 s.

The dashboard's browser tests (`test_dashboard_browser.py`) need Playwright, and are
skipped without it:

```sh
python -m pip install playwright && python -m playwright install chromium
python -m unittest discover -s tests -p "test_dashboard_browser.py"
```

They fail on any Content-Security-Policy violation and on any request to another host.

`tests/measure_planner.py` compares this planner with the starting policy on sample
quarters of the Stage 4 simulator and its profiles (see its docstring).
