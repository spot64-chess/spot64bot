Grade each finding by the procedure's severities:

- `blocker` for an unmet acceptance criterion, a failed merge check or a broken rule or guardrail.
- `critical` for a demonstrated risk of data loss or corruption, exposed credentials or private data, or a security defect.
- `major` for a demonstrated regression or a material correctness or contract defect in what the PR changes.
- `minor` for optional improvements and for defects that predate the PR that it does not make worse.

Word each item for the author:

- For findings name file:line, impact and evidence.
- Keep every item to one or two sentences.
- Merge related probes into one `checked_fine` item.
- List in `limitations` only what affects confidence in this review.
- Shorten each result in `checks_run` to what matters.
