# GitHub operations

Read before the first GitHub write (CLAUDE.md, "GitHub operations"). Use `gh`; where a session has no `gh`, use its connected GitHub tools. Same operation, same rules.

| Operation | CLI (`gh`) | Connected tools (when available) |
|---|---|---|
| Read an issue and its comments | `gh issue view <n> --comments` | `mcp__github__issue_read` method `get`, then `get_comments` |
| Comment on an issue or PR | `gh issue comment` / `gh pr comment` | `mcp__github__add_issue_comment` (PR number as `issue_number`) |
| Change labels | `gh issue edit --add-label/--remove-label` | `mcp__github__issue_write` method `update` with `labels`: **replaces the whole set**, so read the current labels first (`issue_read` method `get_labels`) |
| Create a sub-issue and link it | `gh issue create`, then `gh api -X POST repos/pklnx/nuntius/issues/N/sub_issues -F sub_issue_id=<issue .id>` | `mcp__github__issue_write` method `create` with `parent_issue_number: N`; for an existing issue `mcp__github__sub_issue_write` method `add` with `sub_issue_id` (the issue's id, not its number) |
| Open a PR with a label | `gh pr create --label <l>` | `mcp__github__create_pull_request` (cannot set labels), then `mcp__github__issue_write` method `update` with `labels` on the PR number |
| Read a PR and its diff | `gh pr view`, `gh pr diff` | `mcp__github__pull_request_read` method `get`, `get_diff` (`get_files` for the file list) |
| Read check status once | `gh pr checks <n>` | `mcp__github__pull_request_read` method `get_check_runs` (plus `get_status` for commit statuses) |
| Coordinator waits for CI (first wait until the checks appear) | background `gh pr checks <n> --watch --interval 120 >/dev/null 2>&1; gh pr checks <n>` | none: read `get_check_runs` once per check-in |
| Merge | `gh pr merge <n> --squash --match-head-commit <sha>` | `mcp__github__merge_pull_request` with `merge_method: squash`, `expectedHeadSha: <sha>` |
| Create a milestone | `gh api -X POST repos/pklnx/nuntius/milestones -f title=0.2.0 -f description='<goal>'` | none: needs `gh api` |
| Rename or close a milestone | `gh api -X PATCH repos/pklnx/nuntius/milestones/<number> -f title=<X.Y.Z>` / `-f state=closed` | none: needs `gh api` |
| List milestones (with numbers) | `gh api 'repos/pklnx/nuntius/milestones?state=all'` | none: needs `gh api` |
| Assign an issue or PR to a milestone | `gh issue edit <n> --milestone 0.2.0` (`gh pr edit` for a PR) | `mcp__github__issue_write` method `update` with `milestone`: the milestone **number**, not its title |
