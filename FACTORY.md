# Factory

A software factory of three coding-agent seats in one Band Desktop room. A person drops one stage's written specification into the room. The seats then do the following among themselves:
- turn the specification into a brief;
- review the brief;
- design the change;
- review the design;
- build it;
- review the result;
- verify it.

The mandates in `mandates/` don't name this track, its endpoints or its data. They describe roles that work for any written requirement.

This file covers:
- how to stand the factory up;
- why it is built the way it is, and what that cost;
- how it ran on the four Exposure stages;
- what it measured;
- the bad work it caught.

Every figure here was measured in the room or in a run recorded there. Anything not measured is marked as such.

## 1. The team

| Seat (as the room shows it) | Mandate | Harness | Model | Effort | Owns |
|---|---|---|---|---|---|
| Express Lead | `mandates/expresslead.md` | Claude Code | `claude-opus-5-5` | Model default | Turns each specification into a written brief, assigns work on the room's task board, rules on disputes and trade-offs, and verifies every accepted result itself before reporting to the owner |
| Express Author | `mandates/expressauthor.md` | Claude Code | `claude-opus-5-5` | Model default | Design notes, all implementation, the band's own tests, handoff notes with the real output of every check |
| Express Reviewer | `mandates/expressreviewer.md` | Claude Code | `claude-opus-5-5` | Model default | Independent review of every brief, design note and handoff, including security and privacy. It doesn't edit implementation code |

**Roles as written versus as run.** The mandates were written first, as generic roles:
- Express Lead (heading "Atlas"): backend engineer and coordinator;
- Express Author ("Pixel"): frontend engineer;
- Express Reviewer ("Oracle"): security analyst.

At the start of Stage 1, the owner chose to have Express Author implement every stage, backend and frontend (room log, 2026-12-17 12:14 UTC). Express Lead kept coordination, briefs, rulings and verification. Express Reviewer kept independent review.

The mandates were not rewritten for this. The split above is how the room actually ran.

**The owner (a person, Moazzam).** The owner:
- posted each stage's specification;
- approved each brief;
- approved merges to `main`;
- made a few decisions the seats escalated (section 5).

The owner wrote no code and no reviews.

## 2. How to stand it up

You need:
- Band Desktop with one room;
- Git;
- Python 3.12 or later on the host;
- Docker;
- on Windows, a WSL distribution with Docker integration, because the kickoff harness's isolated mode can't run from Windows Python (see `README.md`).

1. **Create three seats in the room:** Express Lead, Express Author and Express Reviewer. Each is a Claude Code runtime on `claude-opus-5-5` at the model's default effort.
2. **Give each seat its mandate.** Paste the whole of its file from `mandates/` into the seat's instructions. The first three lines name the harness, model and effort. Each seat gets its own Band workspace.
3. **Create the result repository** on the machine, with `main` holding only `README.md`, `FACTORY.md` and `mandates/`.
4. **Give the seats permission** to use Git, Docker, Python and the shell in the result checkout, and in a scratch folder of their own. Keep credentials outside both.
5. **Check addressing.** Each seat sends one `@handle` message to each other seat, and each gets a reply.
6. **Start a stage.** Attach the stage's specification to a message addressed to Express Lead. From there the seats run the workflow in section 4. They post their decisions, findings and verdicts in Chat, and the full briefs, notes and reviews on the room's task board and as room files.
7. **Branches and worktrees.** Express Lead creates one branch per stage (`stage-N-backend`), cut from `main`, in its own Git worktree. Express Author commits only there. The next stage starts as an unchanged copy of the previous stage folder, so earlier folders stay byte-identical. Every handoff shows `git diff <accepted commit> -- stage-<earlier>/` as empty.
8. **Merging.** When Express Reviewer accepts a stage and Express Lead has verified it, the owner approves a fast-forward of `main`. Nothing is pushed until the owner says so.
9. **Usage report.** At the end, run the guide's command once per seat workspace (each seat has its own), then combine the results into `usage.json`:

   ```sh
   python -m harness usage <WORKSPACE> --out <file>
   ```

   The command lists the sessions it counted. Leave out a session that touched the workspace but was not a seat's with `--exclude <session id>`.

## 3. Design decisions and what they cost

These were proposed in Express Author's design notes, challenged in Express Reviewer's reviews, and ruled on by Express Lead.

| Decision | Why | What it cost |
|---|---|---|
| **A Python HTTP service on the standard library only** | No network at run time, nothing to vendor, no dependencies to audit (accepted as Stage 1 decision 6) | Own HTTP handling (`ThreadingHTTPServer`), own JSON validation, and own version parsers for four ecosystems. Playwright is used only in the browser tests |
| **An SQLite event log, `synchronous=FULL` and WAL, committed before every response** | State survives a kill with no shutdown. State and exports are a replay of the same events, so an import is replayed through the live validators rather than trusted | An fsync on every write. Imports replay everything: the Stage 1 worst-case 6.7 MB import took 0.59 s |
| **One global lock around every request** | The highest day, idempotency records and plans stay serial, with no races to reason about | Under a burst, the slowest request is roughly the sum of all 50 requests' work. In Stage 4 a cheap `/releases` waited 1.242 s behind a plan |
| **Rule 4's search kept exact** | Rule 4 is a correctness rule, and an inexact search can produce a plan that fails the audit (Express Lead, Stage 3: "exact beats fast") | Stage 3's adversarial burst, built to make the search hard, first took 0.87–1.18 s on the host, then 0.84–0.91 s in Docker, over our own 0.8 s target |
| **Day views plus patches for `known` (Stage 4)** | Reads of "what was known on day K about day D" come from per-day views, plus the changes later late scans made | Each day's base summary totals are worked out when the day closes, which adds about 0.4 s to importing the big burst document. Each late scan records its per-day totals change |
| **Python 3.14 for Stage 4 only, pinned by digest** | The same code ran about 1.5× faster than on 3.12 (the in-process plan: 0.39 s on 3.14 against 0.516 s on 3.12). That brought the Stage 4 burst under the spec's 1 s | Stage 4's image differs from stages 1–3 (3.12). Stages 1–3 were left as accepted |
| **Our own 0.8 s burst target, under the spec's 1 s** (Stage 2 design review, F2) | A margin for slower judging hardware | Cost a pause in Stage 3 (section 6). The owner waived it for Stages 3 and 4. The spec's 1 s stayed a hard limit |

## 4. The actual workflow

Each stage ran the same steps, on the room's task board (#1–#14) with room files for the long documents:

1. **Specification.** The owner posts `stage-N.md` to Express Lead.
2. **Brief.** Express Lead writes a brief. It contains:
   - the requirements;
   - the decisions the spec leaves open;
   - the files to leave alone;
   - numbered "done when" checks (DW1…DW8).
3. **Independent brief review.** Express Reviewer checks the brief against the spec and proposes amendments (`stage-3-brief-review.md`, `stage-4-brief-review.md`). Express Lead folds them in.
4. **Owner approval** of the amended brief.
5. **Design note.** Express Author writes `stage-N-design.md`:
   - its reading of every ambiguity, citing the spec's lines;
   - the data model;
   - the tests it will add;
   - what it will measure.
   No code is written yet.
6. **Design review.** Express Reviewer accepts the note, or lists what must change. Express Author revises and Express Reviewer re-checks. Code starts only after acceptance.
7. **Code**, on `stage-N-backend`, with the band's own tests.
8. **Handoff.** Express Author posts the hash, the per-stage diff, and the real output of the suite, harness and bursts (`stage-N-handoff.md`), and reports anything over a limit before handing off.
9. **Review.** Express Reviewer reviews a clean `git archive` of that hash. It reruns the suites, runs its own black-box probes, unseen planner seeds and the isolated harness, then posts Accept or Reject. A rejection's findings are settled directly between Express Author and Express Reviewer.
10. **Lead verification.** Express Lead re-checks the acceptance against the brief (branch tip, clean tree, which files changed, empty diffs in earlier stages), then reports to the owner.
11. **Merge.** The owner approves a fast-forward of `main`.

After Stage 4, the same loop (plan → plan review → fix → review → Lead verification) fixed a bug in the Stage 1–3 importers, on its own branch (`importer-fix`, task #13).

## 5. Testing and verification

**The band's own suites:** each stage's `tests/`, standard library `unittest`. Express Reviewer's final counts, each on a clean archive:

| Stage | Tests passed | Where |
|---|---|---|
| 1 | 41 | Windows, Python 3.13, load tests included, at `4ab9735` |
| 2 | 87 | Windows, Python 3.13, load and browser tests included, at `4ab9735` |
| 3 | 112 | Windows, Python 3.13, load and browser tests included, at `4ab9735` |
| 4 | 131, with 7 browser tests skipped | Python 3.14, at `0b447da` (Stage 4 is unchanged since) |

The suites cover:
- every spec rule the brief lists;
- kills with no shutdown;
- forged import documents;
- importing every earlier stage's export from a separate process, with every stored retry replayed byte for byte;
- the planner against brute force and against the spec's starting policy;
- 50 requests in flight at the spec's data volume.

**Express Reviewer's black-box probes**, against the running service:
- **Stage 1:** 105 of 106, and the miss was the probe's own error;
- **Stage 2:** 116 of 119, and the 3 misses were errors in the probes;
- **Stage 3:** 156 of 156, at `5b26b03`;
- **Stage 4:** 237 of 237.

**Unseen planner seeds** (seeds Express Author never used), each with the simulator's rule audit passing:
- **Stage 1:** seed 7, score 40.8;
- **Stage 2:** seed 11, score 44.2;
- **Stage 3:** seed 17, score 23.3;
- **Stage 4:** seed 17, score 28.1.

Express Author also ran:
- **Stage 1:** world_1 seeds 1–5, mean score 39.1;
- **Stage 4:** world_4 seed 1, scoring 22.2 on the standard profile and 15.8 on the interrupted profile.

**The kickoff harness:**
- `harness check` is ok on `main`.
- Final isolated run on `main` at `4ab9735`, by Express Lead, run `23857aae…` from WSL:

| Stage | Checks passed |
|---|---|
| 1 | 8/8 |
| 2 | 12/12 |
| 3 | 6/6 |
| 4 | 6/6 |

  That run had 0 failures, 0 errors, 0 skips, 0 leaks and 0 fabrications. The highest contiguous stage was 4. Each upgrade imported from the previous stage's real image.

**Docker bursts:** our own 50-request bursts, run inside the stage's image at the spec's limits (`--cpus 2 --memory 3g`), 5 runs each, on AC power. Each burst includes a worst-case plan.

**Clean-archive rule:** every review and verification ran on a `git archive` of the exact hash, not on a working directory.

## 6. Measured performance

Each figure is the slowest request of 50 in flight, including a worst-case plan.

| Stage | Where | Result |
|---|---|---|
| 1 | Host (Express Reviewer) | 0.458 s |
| 2 | Host (Express Author) | 0.608 s |
| 2 | Docker (an earlier session) | 0.62–0.94 s |
| 3 | Host | normal 0.579 s, adversarial 0.707 s |
| 3 | Docker | normal 0.568–0.839 s over two sets of 5 runs; adversarial 0.84–0.91 s |
| 3 vs 2 | Docker, alternating, 5 runs each | median 0.732 s for Stage 3 against 0.667 s for Stage 2, on Stage 2's burst |
| 4, first version | Docker, Python 3.12 | 0.931 / 0.998 / 0.999 / **1.242** / **1.082** s, over the spec's 1 s in 2 of 5 runs |
| 4, after one round of optimisation | Docker, Python 3.12 | 1.117 / 1.092 / 0.983 / 1.032 / 0.992 s, still over |
| 4, Python 3.14 only | Docker | 0.829 / 0.969 / **1.040** / 0.829 / 0.948 s, still over |
| 4, final (3.14, plus precomputed late-scan totals and planner inputs), at acceptance | Docker, Express Author, 5 runs each | Stage 4 burst 0.865 / 0.757 / 0.770 / 0.832 / 0.705 s; adversarial 0.800–0.877 s; normal 0.566–0.717 s |
| 4, accepted code (`e503103`), re-timed after acceptance (#16) | Docker, Express Reviewer, 20 adversarial runs | median 0.791 s, max **1.282** s; over the spec's 1 s in 3 of 20 runs (1.030, 1.132, 1.282 s); `POST /plans` median 0.737 s, max 1.269 s; 0 non-2xx |
| 4 with the dashboard redesign (`b939ceb`), same re-time, alternating with the row above (#16) | Docker, Express Reviewer, 20 adversarial runs | median 0.794 s, max **1.001** s; over 1 s in 1 of 20 runs; `POST /plans` median 0.743 s, max 0.940 s; 0 non-2xx |

Our own 0.8 s target was set in the Stage 2 design review. The owner waived it for Stage 3, after the measurements below showed the laptop, not the code, was the cause. For Stage 4, Express Lead ruled that only the spec's 1 s is a hard limit. Stage 4's `world_4` scores were the same before and after the speed work.

**Spikes and margin.** At acceptance, Express Author's 5-run figures above left about 0.13 s under 1 s. The normal burst spiked once to 1.473 s, and in a re-run of 8 one run reached 0.943 s. Each of those spikes came with an import about twice as slow as usual, which we read as the host stalling.

**The independent re-time (#16).** Express Reviewer later re-timed the Stage 4 adversarial burst: 40 Docker runs, strictly alternating `e503103` and `b939ceb`, a fresh container per run (`--cpus 2 --memory 3g`, `python:3.14-slim` pinned by digest), a 30 s cooldown between runs, and the laptop on AC power before and after (battery status 2). Details: room file `burst-16-retime.md`. It gives two separate results:
- **Accepted Stage 4 (`e503103`):** Stage 4 does not always stay under 1 s in the heavy burst on this laptop. 3 of 20 runs went over (1.030, 1.132 and 1.282 s), and each of them coincided with a slow `POST /plans` (0.964–1.269 s). The 0.13 s margin above held only in the 5 runs at acceptance.
- **The dashboard redesign (`b939ceb`):** no regression. The median was 0.794 s against 0.791 s, with 1 run of 20 over 1 s (1.001 s). The two images differ only in the dashboard page, which the burst never requests.

**Dashboard redesign (#15).** After Stage 4, the operations dashboard at `/dashboard` was redesigned in stages 2 and 4 only (one shared page: KPI cards, inline-SVG charts, deployment cards, an upgrade queue), keeping every spec testid and the CSP. It was reviewed in #15 and merged at `b939ceb`. Stages 1 and 3 were not changed.

## 7. Model usage and cost

All three seats ran Claude Code on `claude-opus-5-5` at the model's default effort.

`usage.json` comes from `python -m harness usage`, run once per seat workspace and combined. It holds only model ids, token counts and times.

Token totals by seat, from `harness usage` snapshots taken on 2026-12-20 at about 12:55 UTC, after the dashboard redesign (#15), the burst re-time (#16) and the FACTORY.md correction (#17). All seats used `claude-opus-5-5`, one session each:

| Seat | Input | Cache write | Cache read | Output | First | Last (UTC) |
|---|---|---|---|---|---|---|
| Express Lead | 942 | 3,266,990 | 72,172,809 | 197,011 | 2026-12-16 19:07 | 2026-12-20 12:55 |
| Express Author | 2,514 | 4,335,569 | 241,960,976 | 1,139,736 | 2026-12-17 11:09 | 2026-12-20 12:44 |
| Express Reviewer | 998 | 3,394,957 | 86,903,638 | 291,407 | 2026-12-17 11:09 | 2026-12-20 12:44 |
| **Total** | **4,454** | **10,997,516** | **401,037,423** | **1,628,154** | | |

Two caveats about these figures:
- Express Author's session log contains one blank line, at line 5925, which makes `harness usage` stop with a JSON error. Its figures were counted from a copy of that log with only the blank lines removed, passed with `--home`. Nothing else in the log was changed.
- Express Lead's session started on 2026-12-16 and includes the room's setup and onboarding before Stage 1.

**Elapsed time per stage**, from the room log (UTC), from the specification arriving in the room to Express Reviewer's acceptance of the implementation:

| Stage | From | To | Elapsed |
|---|---|---|---|
| 1 | 2026-12-17 11:25 | 15:10 | 3 h 45 min |
| 2 | 2026-12-17 19:34 | 20:50 | 1 h 16 min (a README correction cycle followed the next morning) |
| 3 | 2026-12-18 12:57 | 19:37 | 6 h 40 min, including a pause of 3 h 49 min while the owner freed disk space (15:16–19:05) |
| 4 | 2026-12-18 19:38 | 22:39 | 3 h 01 min |
| Importer fix (#13) | 2026-12-19 12:54 | 13:44 | 50 min |

These are elapsed times, not seat-busy times. Spend per seat is unmeasured apart from the token counts in `usage.json`.

## 8. How the factory caught bad work

Each case below is in the room log, with the seat that found it and what changed.

1. **A 5,000-digit `limit` returned 500 instead of 422.**
   - Express Reviewer found it while reviewing the Stage 3 brief: Python's `int()` refuses strings over 4,300 digits, and the service also reloaded its whole state on that error path.
   - Express Reviewer's first suggested fix, a 10-digit cap on `as_of` and `limit`, was itself wrong, because leading zeros are valid (`as_of=000000000005`). The owner rejected it with parsing points, and Express Reviewer withdrew it.
   - Stages 3 and 4 now compare the digits as text before any conversion (`validate.bounded`), with tests. Stages 1 and 2 were already accepted and still have it (section 9).
2. **The hash-seed import bug.**
   - Express Author found it while building Stage 4. When one scan closes several packages, the closed exposures are listed in an order set by Python's per-process hash seed. The importers compared that list in order, so an honest export was refused with 422 by a process with another seed, and a Stage 1 export was refused by Stage 2 even with the same seed.
   - Express Reviewer reproduced it independently, including Stage 1 → 3 failing with the same seed, and said it had missed it in its Stage 1–3 reviews. The shipped sample tests never hit it.
   - Stage 4 was built with an order-free comparison. Stages 1–3 were fixed on `importer-fix` (`4ab9735`), with tests that fail on the old code and pass on the fix.
3. **A reviewer amendment that misread finished code.**
   - Express Reviewer's Stage 3 brief amendment A4 assumed Stage 2 checked `/exposures`' `deployment_id` 404 first. Stage 2 checks it last.
   - Express Reviewer caught it in its review of the design note ("my A4 got the existing order wrong"). Express Lead ruled that Stage 2's order stays, so finished behaviour didn't change.
4. **Battery-throttled timings.**
   - Stage 3's Docker burst went to 1.29–1.66 s. Express Author held the handoff and showed the host load test was 3–4× slower than earlier on the same code. Express Lead found the laptop on battery at 43.8% of its CPU speed.
   - On AC power, 2 of 5 runs were still over 0.8 s. Express Lead had an alternating Stage 2 / Stage 3 comparison run in the same image. It showed Stage 3 only 0.01–0.11 s slower than the accepted Stage 2 after the first run, which settled it as the machine, not a regression.
5. **The Stage 4 burst over the spec's 1 s.**
   - Express Author reported it before handing off (1.242 s and 1.082 s), then profiled it after one round of optimisation didn't fix it.
   - Express Lead ruled: Python 3.14 first, then precomputed late-scan totals and pre-built planner inputs, keeping planner results identical and the burst unchanged.
   - Final runs at acceptance: 0.705–0.865 s. A later 20-run re-time of the same code (#16) still went over 1 s in 3 runs (section 6).
6. **The Lead's own mistakes, caught and corrected in the open.**
   - Express Lead sent a report meant for the owner to Express Reviewer, and re-sent it to the owner saying so ("I sent this to Express Reviewer by mistake").
   - Express Lead's first final harness attempt on stages 2–4 failed because its own script ran from the wrong folder. It said so, fixed the script and re-ran.
   - Express Author corrected Express Lead's status summary that the Docker bursts hadn't been run. Express Lead accepted the correction in the room.
7. **Review that changed the work:**
   - The Stage 1 pre-coding review added seven findings and a planner fix.
   - The Stage 2 design review added three conditions:
     - F1, a cross-stage replay test;
     - F2, the burst gate;
     - F3, browser guards.
   - Express Reviewer rejected the Stage 2 README commit `28e8734` with three corrections, fixed in `926ae05`.

## 9. Known limits

- **Browser tests and `libnspr4`:** the dashboard's Playwright tests need the system library `libnspr4`. On our WSL host it is missing, so Chromium doesn't start and those tests error there. Express Reviewer ran the Stage 2 and Stage 3 browser tests on Windows at `4ab9735`, and they passed. Stage 4's browser tests were first run on Windows for the dashboard redesign (#15, `b939ceb`), by Express Author and Express Reviewer, and passed.
- **The adversarial load test inside the image:** run there with the test client sharing the container's 2 CPUs, Stage 4's `AdversarialLoad` misses its own internal 0.8 s check (one plan took 1.101 s). On the host it passes.
- **pyflakes:** it was not run on Stage 4, because it isn't installed in our environment.
- **No socket timeout:** the HTTP server sets none. Express Reviewer noted this in its Stage 1 review. It was left as is so that accepted commits didn't change.
- **The `limit` 500 in stages 1 and 2:** a `limit` of more than 4,300 digits still returns 500 instead of 422 there. Stages 3 and 4 fix it. The earlier folders were left as accepted.
- **Human input:** the run had more of it than the single dispatch per stage that the rules describe. The owner approved briefs and merges, decided the 0.8 s waiver, plugged the laptop in, freed disk space, and on 2026-12-18 at 19:34 told the band to stop the performance discussion and hand Stage 3 to review. All of it is in the room log.
