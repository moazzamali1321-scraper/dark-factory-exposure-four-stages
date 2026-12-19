# Exposure: Starfield x BAND Dark Factory submission

**Track:** `exposure`. Stages completed: **stage 1** to **stage 4**, in `stage-1/` to `stage-4/`.

On `main` at `4ab9735`, the kickoff harness in isolated mode, run from Linux (WSL with Docker integration), passes all four stages:

| Stage | Checks passed |
|---|---|
| 1 | 8/8 |
| 2 | 12/12 |
| 3 | 6/6 |
| 4 | 6/6 |

The highest contiguous stage is 4, with 0 leaks. See [Run the checks](#run-the-checks).

**Team:** BotSquad
**Team Members:**
- Moazzam Ali
- Rimsha Arif

The software in `stage-1/` to `stage-4/` was built by a three-seat factory in one Band Desktop room:

| Seat (as the room shows it) | Mandate | Role in this run |
|---|---|---|
| Express Lead (Atlas) | `mandates/expresslead.md` | Coordinates the work, writes the task briefs, rules on disputed decisions, verifies each accepted result |
| Express Author (Pixel) | `mandates/expressauthor.md` | Writes the design notes and implements every stage |
| Express Reviewer (Oracle) | `mandates/expressreviewer.md` | Reviews each brief, design and handoff independently, including security |

How the factory works, what it cost and how it catches bad work is in `FACTORY.md`.

## How to read this repository

| Path | What it is |
|---|---|
| `README.md` | This file |
| `FACTORY.md` | The factory: seats, how to stand it up, design choices and their costs, workflow, verification, measured performance and spend, and failures it caught |
| `mandates/` | One mandate per seat, each naming its harness and model |
| `room.json` | The Band room, downloaded unchanged from the Band console (Download full session) |
| `usage.json` | Tokens the agents used, per model (`python -m harness usage`) |
| `stage-1/` | The stage-1 service: `Dockerfile`, `RUN.md`, source in `app/`, and the band's own tests in `tests/` |
| `stage-2/` | Stage 1 carried forward. It adds version ecosystems, yanks, freezes, slot-counted plans, import of a stage-1 export, and the operations dashboard at `/dashboard` |
| `stage-3/` | Stage 2 carried forward. It adds release requirements (`requires`), the `via` path of each exposure, reads of the past (`as_of`), a requirement-aware planner, and import of stage-1 and stage-2 exports |
| `stage-4/` | Stage 3 carried forward. It adds advisory amendments and withdrawals, exploits flagged with `since`, late scans, reads of what was known (`known`), acceptances, upgrades that fail, and import of stage-1 to stage-3 exports |

Each stage folder is a complete service on its own, and each leaves the folders before it unchanged.

- **Stages 1 to 3:** Python 3.12 HTTP services that use only the standard library.
- **Stage 4:** the same, on Python 3.14 (see `FACTORY.md`).
- **State:** an SQLite event log under `/data`, committed before every response.

Each folder's `RUN.md` explains how to run it.

## Run the service

From `stage-4/` (the latest stage):

```sh
docker build -t exposure-stage-4 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-4
```

Then `GET http://127.0.0.1:8080/health` answers `200`, and the operations dashboard is at `http://127.0.0.1:8080/dashboard`. See `stage-4/RUN.md` for:
- the data volume;
- `PLANNER=baseline`;
- importing earlier stages' exports.

An earlier stage runs the same way from its own folder. For example, from `stage-1/`:

```sh
docker build -t exposure-stage-1 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1
```

## Run the checks

The band's own tests need Python 3.12 or later and nothing else. Run them from any stage folder:

```sh
python -m unittest discover -s tests -p "test_*.py"
```

Two things to know:
- **Folders side by side:** the upgrade tests in `stage-2/` to `stage-4/` run the earlier stage folders unchanged, so keep the folders next to each other.
- **Browser tests:** from `stage-2/` on, the dashboard's browser tests also need Playwright and its Chromium, and are skipped without them. See that stage's `RUN.md`.

The kickoff package's harness runs from the root of the kickoff package (`starfield-buildathon-2026`), with `harness/requirements.txt` installed:

```sh
python -m harness check --track exposure <path-to-this-repository>
python -m harness run --track exposure --repo <path-to-this-repository> --stage 4 --mode isolated
python -m harness run --track exposure --repo <path-to-this-repository> --all --mode isolated
```

A `--stage 4` run checks stages 1 to 3 too, and runs each earlier stage folder as an upgrade source.

**On Windows:**
- Set `PYTHONUTF8=1` for the harness.
- `--mode isolated` cannot run from Windows Python. The harness passes the stage's test folder to its Linux runner container as a Windows path with backslashes (`harness/cli.py`, where `pytest_args` is built from `path.relative_to(ROOT)`), and pytest there reports `file or directory not found`.
- Run isolated mode from Linux instead: Linux itself, WSL with Docker integration enabled, or a Linux container that uses the host's Docker engine. The paths are then POSIX. All the isolated results above were run from WSL.
