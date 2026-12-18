# Running Exposure (stage 3)

Build and start the service on port 8080 with no manual setup:

```sh
docker build -t exposure-stage-3 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-3
```

Run this from this folder (`stage-3/`). `GET /health` answers `200` once the service is ready.
The operations dashboard is at `GET /dashboard` (for example `http://localhost:8080/dashboard`).
Loading the page needs no token; the page asks for the operations token.

- `PORT` sets the listening port (default `8080`).
- State is kept in `/data`, a declared volume, so it survives a restart of the container
  (`docker restart` or a kill), including one that gives the process no chance to shut
  down. That includes the history that reads of the past (`as_of`) need. To keep it across
  *new* containers as well, add `-v exposure-data:/data`.
- `PLANNER=baseline` switches the planner to the Stage 3 spec's starting policy. That is
  only for comparing quarter losses. The default is the service's own planner.
- `POST /_test/import` also accepts a Stage 2 export (format version 2) and a Stage 1 export
  (format version 1). Their releases require nothing, Stage 1 packages become `plain`
  packages, and their stored retries replay unchanged. After such an import, `as_of` must be
  at least the highest day the document records.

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
- the planner: rules 3 and 4 with requirements, the closing-set search against brute force,
  and the starting policy against a slow version written from the spec's words
  (`test_planner.py`);
- a kill with no shutdown;
- export and import, including forged documents;
- Stage 2 and Stage 1 exports imported here, with every stored retry replayed byte for byte
  and the `as_of` lower bound (`test_upgrade.py`; it runs `../stage-2` and `../stage-1`
  unchanged, so those folders must sit beside this one);
- 50 requests in flight at the spec's data volume, reads of the past among them, and the
  same with a plan built to make rule 4's search hard (`test_load.py`). Each asserts the
  slowest request answers within 0.8 s, a margin under the spec's 1 s. Known limit: in
  the image with `--cpus 2 --memory 3g`, the adversarial burst's slowest request
  measured 0.84–0.91 s. Rule 4's search is kept exact rather than cut short.

The dashboard's browser tests (`test_dashboard_browser.py`) need Playwright, and are
skipped without it:

```sh
python -m pip install playwright && python -m playwright install chromium
python -m unittest discover -s tests -p "test_dashboard_browser.py"
```

They fail on any Content-Security-Policy violation and on any request to another host.

`tests/measure_planner.py` compares this planner with the starting policy on sample
quarters of the Stage 3 simulator and its profiles (see its docstring).
