# Exposure: Starfield x BAND Dark Factory submission

**Track:** `exposure`. Stages completed: **stage 1** (`stage-1/`) and **stage 2** (`stage-2/`).
Stage 2 passes the kickoff harness in host mode and, run from Linux (WSL with Docker
integration), in isolated mode (see [Run the checks](#run-the-checks)).

**Team:** BotSquad
**Team Members:**
- Moazzam Ali
- Rimsha Arif

The software in `stage-1/` and `stage-2/` was built by a three-seat factory in one Band Desktop room:

| Seat (as the room shows it) | Mandate | Role |
|---|---|---|
| Express Lead (Atlas) | `mandates/expresslead.md` | Coordinates the work, writes the task briefs, rules on disputed decisions |
| Express Author (Pixel) | `mandates/expressauthor.md` | Implements the work items |
| Express Reviewer (Oracle) | `mandates/expressreviewer.md` | Reviews each handoff independently, including security |

How the factory works, what it costs and how it catches bad work is in `FACTORY.md`.

## How to read this repository

| Path | What it is |
|---|---|
| `README.md` | This file |
| `FACTORY.md` | The factory: seats, design choices, costs, failure handling |
| `mandates/` | One mandate per seat, each naming its harness and model |
| `room.json` | The Band room, downloaded unchanged from the Band console (Download full session). Committed; the team owner replaces it with the final download at the end of the run. |
| `usage.json` | Tokens the agents used, per model (`python -m harness usage`) |
| `stage-1/` | The stage-1 service: `Dockerfile`, `RUN.md`, source in `app/`, the band's own tests in `tests/` |
| `stage-2/` | The stage-2 service, laid out the same way. It adds version ecosystems, yanks, freezes, slot-counted plans, import of a stage-1 export, and the operations dashboard at `/dashboard` |

`stage-1/` is a Python 3.12 HTTP service that uses only the standard library. State is an
SQLite event log under `/data`, committed before every response. See `stage-1/RUN.md`.
`stage-2/` is built the same way and leaves `stage-1/` unchanged. See `stage-2/RUN.md`.

## Run the service

From `stage-2/` (the latest stage):

```sh
docker build -t exposure-stage-2 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-2
```

Then `GET http://127.0.0.1:8080/health` answers `200`, and the operations dashboard is at
`http://127.0.0.1:8080/dashboard`.

From `stage-1/`, the stage-1 service on its own:

```sh
docker build -t exposure-stage-1 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1
```

## Run the checks

The band's own tests, from `stage-1/` or `stage-2/`, need Python 3.12 or later and nothing
else:

```sh
python -m unittest discover -s tests -p "test_*.py"
```

In `stage-2/`, the dashboard's browser tests also need Playwright and its Chromium, and are
skipped without them; see `stage-2/RUN.md`.

The kickoff package's harness, from the root of the kickoff package
(`starfield-buildathon-2026`), with `harness/requirements.txt` installed:

```sh
python -m harness check --track exposure <path-to-this-repository>
python -m harness run --track exposure --repo <path-to-this-repository> --stage 1 --mode host
python -m harness run --track exposure --repo <path-to-this-repository> --stage 1 --mode isolated
python -m harness run --track exposure --repo <path-to-this-repository> --stage 2 --mode host
python -m harness run --track exposure --repo <path-to-this-repository> --stage 2 --mode isolated
```

A `--stage 2` run checks stage 1 too, and runs `stage-1/` as the upgrade source.

**Stage 2 status:** host mode passes (stage 1 and stage 2). Isolated mode passes (stage 1
and stage 2) when run from Linux (WSL with Docker integration); see the Windows note below.

**On Windows:**
- Set `PYTHONUTF8=1` for the harness.
- `--mode isolated` cannot run from Windows Python. The harness passes the stage's test
  folder to its Linux runner container as a Windows path with backslashes
  (`harness/cli.py`, where `pytest_args` is built from `path.relative_to(ROOT)`), and
  pytest there reports `file or directory not found`.
- Run isolated mode from Linux instead (Linux, WSL with Docker integration enabled, or a
  Linux container that uses the host's Docker engine). The paths are then POSIX.
