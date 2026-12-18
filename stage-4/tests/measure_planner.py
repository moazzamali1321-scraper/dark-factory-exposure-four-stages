"""Compare the planner's quarter loss with the stage 4 starting policy on sample quarters.

Usage (two running services, one started with PLANNER=baseline; the first URL is that one):
    python tests/measure_planner.py <kickoff>/challenges/exposure/test \
        http://127.0.0.1:8091 http://127.0.0.1:8092
        [--profile standard|shared|staggered|interrupted] [seed ...]

Uses the kickoff package's stage-4 simulator, `world_4` (its quarters, profiles and audit,
which includes reads of the past, late scans, acceptances and failed upgrades), and
`held.quarter_score`, as the participant guide describes. Nothing here is part of the
service.
"""
from __future__ import annotations

import sys
import time


def main() -> None:
    folder, baseline_url, service_url, *rest = sys.argv[1:]
    profile = "standard"
    if rest[:1] == ["--profile"]:
        profile, rest = rest[1], rest[2:]
    seeds = rest
    sys.path.insert(0, folder)
    import held  # pylint: disable=import-outside-toplevel,import-error
    import world_4 as world  # pylint: disable=import-outside-toplevel,import-error

    def loss(url: str, seed: int):
        started = time.monotonic()
        http = world.Http(url)
        played = world.World(world.make_quarter(seed, profile=profile), http)
        result = played.play()
        world.audit(played)
        http.close()
        return result.loss, http.slowest, time.monotonic() - started

    scores = []
    for seed in [int(s) for s in seeds] or [1, 2, 3]:
        start, start_slowest, _ = loss(baseline_url, seed)
        mine, slowest, took = loss(service_url, seed)
        score = held.quarter_score(mine, start)
        scores.append(score)
        print(f"{profile} seed {seed}: baseline loss {start}, planner loss {mine}, score {score}, "
              f"slowest request {max(slowest, start_slowest):.3f}s, quarter {took:.0f}s",
              flush=True)
    print(f"mean score {sum(scores) / len(scores):.1f}")


if __name__ == "__main__":
    main()
