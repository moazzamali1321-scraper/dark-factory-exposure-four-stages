# Running Exposure (stage 2)

Build and start the service on port 8080 with no manual setup:

```sh
docker build -t exposure-stage-2 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-2
```

Run this from this folder (`stage-2/`). `GET /health` answers `200` once the service is ready.
The operations dashboard is at `GET /dashboard` (for example `http://localhost:8080/dashboard`).
Loading the page needs no token; the page asks for the operations token.

- `PORT` sets the listening port (default `8080`).
- State is kept in `/data`, a declared volume, so it survives a restart of the container
  (`docker restart` or a kill), including one that gives the process no chance to shut
  down. To keep it across *new* containers as well, add `-v exposure-data:/data`.
- `PLANNER=baseline` switches the planner to the Stage 2 spec's starting policy. That is
  only for comparing quarter losses. The default is the service's own planner.
- `POST /_test/import` also accepts a Stage 1 export (format version 1). Its packages become
  `plain` packages, and its stored retries replay unchanged.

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
- a kill with no shutdown;
- export and import, including forged documents;
- a Stage 1 export imported here, with every stored retry replayed byte for byte
  (`test_upgrade.py`; it runs `../stage-1` unchanged, so that folder must sit beside this one);
- 50 requests in flight at the spec's data volume, the slowest within 0.8 s (`test_load.py`).

The dashboard's browser tests (`test_dashboard_browser.py`) need Playwright, and are
skipped without it:

```sh
python -m pip install playwright && python -m playwright install chromium
python -m unittest discover -s tests -p "test_dashboard_browser.py"
```

They fail on any Content-Security-Policy violation and on any request to another host.

`tests/measure_planner.py` compares this planner with the starting policy on sample
quarters (see its docstring).
