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
| Post a PR review with comments on lines | "Posting a review" below | `mcp__github__pull_request_review_write` method `create` with `commitID` and no `event`, then `mcp__github__add_comment_to_pending_review` (`subjectType: LINE`) per finding, then method `submit_pending` with `event: COMMENT` and the body |
| List the review threads of a PR | "Review threads" below | `mcp__github__pull_request_read` method `get_review_comments` (shows no review id: go by the thread ids you noted after posting) |
| Answer a review thread | `gh api -X POST repos/pklnx/nuntius/pulls/<n>/comments/<comment id>/replies -F body=@reply.md` | `mcp__github__add_reply_to_pull_request_comment` with `commentId` |
| Resolve a review thread (who may: `process.md`, "Reviews on GitHub") | "Review threads" below | `mcp__github__pull_request_review_write` method `resolve_thread` with `threadId` |
| Read check status once | `gh pr checks <n>` | `mcp__github__pull_request_read` method `get_check_runs` (plus `get_status` for commit statuses) |
| Coordinator waits for CI (first wait until the checks appear) | background `gh pr checks <n> --watch --interval 120 >/dev/null 2>&1; gh pr checks <n>` | none: read `get_check_runs` once per check-in |
| Merge | `gh pr merge <n> --squash --match-head-commit <sha>` | `mcp__github__merge_pull_request` with `merge_method: squash`, `expectedHeadSha: <sha>` |
| Create a milestone | `gh api -X POST repos/pklnx/nuntius/milestones -f title=0.2.0 -f description='<goal>'` | none: needs `gh api` |
| Rename or close a milestone | `gh api -X PATCH repos/pklnx/nuntius/milestones/<number> -f title=<X.Y.Z>` / `-f state=closed` | none: needs `gh api` |
| List milestones (with numbers) | `gh api 'repos/pklnx/nuntius/milestones?state=all'` | none: needs `gh api` |
| Assign an issue or PR to a milestone | `gh issue edit <n> --milestone 0.2.0` (`gh pr edit` for a PR) | `mcp__github__issue_write` method `update` with `milestone`: the milestone **number**, not its title |

## Posting a review

Write `review.json`, then post it once:

```json
{
  "commit_id": "<full SHA of the reviewed head>",
  "event": "COMMENT",
  "body": "## Review\n\nVerdict: ...",
  "comments": [
    {"path": "internal/a/b.go", "line": 12, "side": "RIGHT", "body": "..."}
  ]
}
```

```sh
gh api -X POST repos/pklnx/nuntius/pulls/<n>/reviews --input review.json --jq '.id, .html_url, .state, .commit_id'
```

- `side` is `RIGHT` for an added or unchanged line, `LEFT` for a deleted one. A range adds `start_line` and `start_side`; `line` is its last line.
- Without line findings, `comments` is `[]`.
- Without `event` the review stays an unposted draft; the answer must say `COMMENTED` and name the reviewed SHA.
- Right after posting, list the threads (below) and note the ids of yours.
- A line outside the diff makes GitHub refuse the whole review (422): put that finding in the body.

## Review threads

List them, each with the id of the review it came from (your own threads are those with your review's id), then resolve one:

```sh
gh api graphql --paginate -F pr=<n> -f query='query($pr: Int!, $endCursor: String) { repository(owner: "pklnx", name: "nuntius") { pullRequest(number: $pr) { reviewThreads(first: 100, after: $endCursor) { pageInfo { hasNextPage endCursor } nodes { id isResolved path line comments(first: 1) { nodes { databaseId body pullRequestReview { databaseId } } } } } } } }'
gh api graphql -f thread=<thread id> -f query='mutation($thread: ID!) { resolveReviewThread(input: {threadId: $thread}) { thread { isResolved } } }'
```

The `databaseId` of the first comment is the `<comment id>` for an answer.
