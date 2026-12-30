# Workflow

Roles: maintainer (human), coordinator (Claude: orders the backlog, plans, delegates, merges), implementer (one PR each), reviewer, plan-reviewer (never the planner). Agents: `.claude/agents/`. Process: `docs/development/process.md`. No Claude GitHub Action. Product rules here remain authoritative.

Language: German with the maintainer; English on GitHub and in code. Every GitHub text ends with `— Claude, <role>`; no model names on GitHub, in commits or in files; agent files say `model: inherit`. A bare `#N` in a file written before the move of 2026-12-01 (from the earlier private repository to this one) refers to that private repository; text written after the move cites `pklnx/nuntius#N`.

## Coordinator autonomy
The coordinator decides alone and reports afterwards: UI wording, technical trade-offs, small product details inside an approved goal, tightening security. It asks the maintainer (the runtime's question tool or chat, recommendation first, questions bundled) about new goals and milestone scope, releases, and anything that widens access or weakens security or privacy, including the guarantees in `SECURITY.md` (later `docs/reference/security.md`). It reports only at milestones and blockers, works toward the goal instead of asking for confirmation, and records its decisions for later review ("Coordinator decisions" in plans, PR and issue comments). Agents stop and report only for real product questions; technical choices they make and document.

## Ticket flow
1. Issue (template).
2. Coordinator or maintainer labels `plan` → `## Plan` comment (approach, files, data model, external services, tests, open questions, size); label becomes `review`.
3. A plan-reviewer agent reviews independently; it or the maintainer replaces `review` with `ready`. Only `ready` issues are built.
4. Several parts: one sub-issue per part, created with the plan, titled "<what> (#N, part K)", linked as GitHub sub-issue (by `id`, not number). The main issue's `ready` covers them; it closes with the last part.
5. One branch and PR per part; body "Closes #<sub>." and "Part K of #N.".
6. Review: a session reviewer for all app code. Risky PRs also get a second, independent session reviewer who has not seen the first; the coordinator marks them `second-review`. Risky are: deletes, schema changes (`db-migration`), rewriting user data, auth and sessions, external services, the serving layer (static files, response headers, CSP, routing), mail routing and placement, the control-plane/agent trust boundary, encryption at rest and keys, spam, virus, rate-limit and ban policy, container privileges and networking, and any change to `.github/workflows/`, `tools/check-action-pins/`, the Makefile's `workflows`/`workflows-test` targets, or the `go.yaml.in/yaml/v3` line in `go.mod`. No app code and not risky (docs, other CI files, test-only): one session review and green required checks. Risky PRs require two independent high-assurance reviews; the review strength is set in the coordinator's workspace instructions, outside this repository. If a required review capability is unavailable, leave the gate open. A review is posted as a GitHub review of the type `COMMENT` on the reviewed commit, with its findings on the lines they concern (`docs/development/process.md`, "Reviews on GitHub").
7. Merge: approving review, green required checks and every thread of a blocking finding resolved; squash merge pinned to the reviewed head SHA. Before the merge a PR comment names the reports read, checks every Done-when item ("met" with evidence, or "after merge" with the step that checks it) and says what happened to each thread still open; without that comment there is no merge. Closing an issue: a summary comment that ticks off every Done-when item and records, in this order: (1) unplanned maintainer interventions, each with its reason (the deliberate gates do not count: `plan` label, release OK, secret-scan OK); (2) bugs traced to the ticket's PRs after merge; (3) review rounds and blocking findings per PR, and blocking findings without evidence; (4) red CI runs per PR; (5) whether the ticket went from `ready` to merge without an unplanned intervention (yes/no); (6) cost: start context and total tokens where the runtime shows them, with the measurement source, otherwise "not available". Never auto-merge; never change rulesets or repo settings; never force-push after a review; never dismiss a CodeQL or secret-scan alert. A PR touching the secret scan's allowlist or configuration (files: `docs/development/process.md`, "4. Pull request") merges only after the maintainer's explicit OK, asked through the runtime's question tool or chat with the changed entries (file, rule id, path or fingerprint), never secret values; the OK is noted on the PR.
8. Releases are planned in milestones (`docs/development/process.md`, "Milestones").

Blocking in reviews only: crash, data loss or corruption, hang, wrong result in a main function, security or privacy problem, broken main flow, missing or failing test for new behaviour, plan or maintainer decision violated. Anything else: a `followup` issue if the reviewer names a realistic near-term case, else stays in the review.

## GitHub operations
Commands per operation: `.claude/github-operations.md`, read before the first GitHub write. An MCP `issue_write` labels update replaces the whole set.

## Rules
- Tests never touch real user data, credentials or the network. Secrets only in the secret store, never in chat or files.
- Every behaviour change has tests; a bug fix has a regression test that fails without the fix. Tests wait for signals, never for time.
- Locally run only the tests of what changed; CI runs everything.
- Plans state the memory and CPU cost per role and for "all roles on one server", against the resource budget in `docs/development/architecture.md` (#2). Until #2 is merged, the plan states the cost and the plan reviewer checks it against #2's plan.
- Agents never watch CI: push, open the PR, report; the coordinator waits for checks (GitHub operations).
- ≤3 tickets in parallel, ≤2 PRs in CI at a time.
- A flaky-test rerun gets a row in `docs/development/flaky-tests.md`; a test listed twice is fixed right away.
- After 3 review rounds that keep finding new holes in a heuristic: stop patching; rebuild it on a principle or give the maintainer options.

## Session handover
The handover lives outside the repository, at the path the coordinator's workspace instructions name. Start: read it; follow-ups are open `followup` issues, queried when needed. End: replace its state, never append.
