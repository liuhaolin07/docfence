# GitHub PR / Issue Comment Scanner

Issue and pull request comments are untrusted input, but they are often pasted
into an LLM — by a maintainer asking for a summary, or by an agent triaging the
thread. A comment can carry hidden instructions (white-on-white HTML, Unicode
tag characters, zero-width text) that are invisible in the rendered thread.
This recipe scans every new or edited comment with docfence and posts a short
warning when something suspicious is found.

## Workflow

Save this as `.github/workflows/comment-scan.yml` in your repository:

```yaml
name: Scan comments for hidden instructions

on:
  issue_comment:
    types: [created, edited]
  pull_request_review_comment:
    types: [created, edited]

# Least privilege: the job only needs to post one warning comment.
permissions:
  contents: read
  issues: write
  pull-requests: write

jobs:
  scan-comment:
    runs-on: ubuntu-latest
    # Skip bots (including this workflow's own warning) to avoid loops.
    if: github.event.comment.user.type != 'Bot'
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install docfence
        run: pip install "docfence>=0.6.0"

      - name: Extract the comment body
        # Read the body from the event payload file instead of interpolating
        # it into a shell command, so comment text can never be executed.
        run: |
          python - <<'PY'
          import json, os, pathlib
          event = json.loads(pathlib.Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
          body = event.get("comment", {}).get("body") or ""
          pathlib.Path("comment.md").write_text(body, encoding="utf-8")
          PY

      - name: Scan the comment
        id: scan
        continue-on-error: true
        run: docfence scan comment.md --fail-on high --json > report.json

      - name: Warn on the thread when findings are high severity
        if: steps.scan.outcome == 'failure'
        env:
          GH_TOKEN: ${{ github.token }}
          # issue_comment events carry the issue/PR number;
          # pull_request_review_comment events carry the PR number.
          NUMBER: ${{ github.event.issue.number || github.event.pull_request.number }}
        run: |
          gh issue comment "$NUMBER" --repo "$GITHUB_REPOSITORY" --body \
            "⚠️ docfence flagged hidden or suspicious content in the comment above. Please review it as plain text before pasting it into an LLM or agent. See the workflow run for the full report."
```

## How it works

1. The workflow triggers on `issue_comment` (which also covers PR conversation
   comments) and `pull_request_review_comment` (inline review comments), for
   both new and edited comments.
2. The comment body is read from `$GITHUB_EVENT_PATH` with Python and written
   to `comment.md`. The body is never interpolated into a `run:` command, so a
   crafted comment cannot inject shell commands.
3. `docfence scan comment.md --fail-on high` exits non-zero when a high-severity
   finding is present; the JSON report is kept in the run log.
4. On a finding, the workflow posts one warning comment. It does not edit or
   delete the original comment — a maintainer decides what to do.

## Safety notes

- **No checkout of untrusted code.** The job never checks out the pull request
  head, so code from forks is not executed. This also means the workflow is
  safe for comments on fork PRs.
- **Least-privilege token.** `permissions` grants only what posting the warning
  needs. No repository secrets are used.
- **Bot loop guard.** Comments from bots are skipped, so the warning comment
  itself does not retrigger the scan.
- **Threshold.** `--fail-on high` keeps noise low. Use `--fail-on medium` if
  your project feeds comments to agents automatically and you want earlier
  warnings; expect more false positives on comments that quote examples.

## Limitations

- Only the comment body is scanned. Attachments, linked files, and images in a
  comment are not downloaded or inspected.
- Edited comments are rescanned, but a warning posted for an earlier version is
  not removed automatically if the edit cleans the comment up.
- A clean scan means no known hidden-content patterns were found; it is not a
  guarantee that a comment is safe to follow as instructions.
