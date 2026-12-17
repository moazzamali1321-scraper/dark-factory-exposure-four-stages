# Running Exposure (stage 1)

Build and start the service on port 8080 with no manual setup:

```sh
docker build -t exposure-stage-1 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1
```

Run this from this folder (`stage-1/`). `GET /health` answers `200` once the service is ready.

- `PORT` sets the listening port (default `8080`).
- State is kept in `/data`, a declared volume, so it survives a restart of the container
  (`docker restart` or a kill), including one that gives the process no chance to shut
  down. To keep it across *new* containers as well, add `-v exposure-data:/data`.
- `PLANNER=baseline` switches the planner to the spec's §14 starting policy. That is only
  for comparing quarter losses. The default is the service's own planner.

## Tests

Standard library only, Python 3.12 or later, from this folder:

```sh
python -m unittest discover -s tests -p "test_*.py"
```

The tests start the service as a child process on a free port with a temporary data
folder. They cover:
- validation, the order of checks, days, exposures and paging, plans, and retries;
- a kill with no shutdown;
- export and import, including forged documents;
- 50 requests in flight at the spec's data volume.

`tests/measure_planner.py` compares this planner with the §14 policy on the kickoff
package's sample quarters (see its docstring).
