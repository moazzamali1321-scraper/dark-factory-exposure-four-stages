# Factory

A reusable software factory with three distinct coding-agent seats in one Band Desktop room. The team works from written requirements supplied with each task; these role instructions are not tied to a particular product, industry, technology stack or challenge.

## Seats and responsibilities

| Seat | Role | Primary responsibility | Boundaries |
|---|---|---|---|
| Atlas | Backend Engineer | Backend architecture, APIs, data, persistence, backend implementation and team task coordination | Does not perform the independent security assessment or own frontend implementation |
| Pixel | Frontend Engineer | User interface, interaction, accessibility, frontend state and backend integration | Does not approve its own work or change backend contracts without coordination |
| Oracle | AI Security Analyst | Security and privacy analysis, with AI-specific assessment when the system actually contains AI/ML components | Does not edit or commit implementation code; does not invent AI requirements |

Each seat's actual harness, model and effort must be recorded at the top of its corresponding file in `mandates/`. Copy the values exactly from Band Desktop; never guess or use placeholders as if they were real values.

## How a task is started

1. A human dispatches one complete task to Atlas. The task should identify the requirements, result repository, constraints, deliverables and definition of done. This is the only human input during that run.
2. Atlas reads the complete requirements, creates a concise work plan and status list, and identifies dependencies between backend, frontend and security work.
3. Atlas ensures all required seats are present in the room before the first handoff.
4. Atlas sends each seat a complete handoff containing the relevant requirements, paths, constraints and acceptance criteria. A handoff must not depend on a seat reading earlier room messages.
5. The team works only on the currently dispatched phase. When work is divided into phases, finish and freeze one phase before opening the next phase's requirements.

## How the seats collaborate

- Seats communicate in the Band room and address one another using the exact `@handle` shown there.
- Atlas coordinates task status and backend/frontend integration points. Atlas and Pixel agree API contracts and data shapes before integrating dependent work.
- Pixel reports the committed frontend revision, changed files, actual checks and known limitations to Atlas and Oracle.
- Oracle independently assesses relevant security and privacy properties. AI-specific analysis applies only when the assigned system actually includes AI/ML components.
- Every handoff includes enough context for the receiving seat to act without guessing. Long handoffs are split into numbered messages with the total number stated.
- A seat reports blockers with evidence rather than waiting for human intervention after dispatch.

## Quality and security rules

- Build to the written requirements, not merely to supplied tests. Tests may cover only part of the requirements.
- Do not modify official requirements, supplied checks or files marked read-only.
- Do not add unrequested features, dependencies or AI components.
- Keep credentials, tokens and personal data out of source control and logs.
- Oracle distinguishes confirmed defects, plausible risks and optional hardening recommendations. Findings must include evidence and practical mitigations.
- Run checks from a clean state where the task provides instructions. Report commands and actual results; distinguish passed, failed and not run.
- No seat claims a message was sent, a check passed, a scan ran or a revision was committed unless it observed that result.
- No seat asks the human for input, approval or confirmation after dispatch, or waits for a human reply. Resolve questions within the team from the written requirements; document unresolved blockers with evidence.

## Completion report

Atlas posts one final report in the room when the task is complete or blocked. It includes:
- what was delivered and the final committed revision
- the backend and frontend work completed
- the checks actually run and their results
- Oracle's security/privacy assessment, including any AI-specific checks that were applicable
- unresolved findings, failures, missing work and blockers, with evidence

## Design choices and trade-offs

- **Distinct responsibilities:** backend, frontend and security analysis have clear owners. This reduces ambiguity but requires deliberate integration and handoffs.
- **Independent security analysis:** Oracle does not implement fixes, helping preserve assessment independence. The cost is an additional review-and-fix cycle when findings are confirmed.
- **Complete handoffs:** repeating relevant requirements costs tokens, but reduces reliance on partial context and earlier messages.
- **Requirements over tests:** seats inspect the written requirements because supplied tests may not exercise every required behavior.

## To complete after the submitted run

<!-- Fill in with measured data from the actual submitted run. Do not invent or leave placeholders in the submitted version. -->
- Setup steps for each seat in Band Desktop
- Measured time per phase and tokens or spend per model (use the recorded usage data)
- What was tried that failed and what changed because of it
- One bad result the factory caught, with evidence and how the team recovered
