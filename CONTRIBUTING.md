# Contributing

This fork is maintained in the open. This page says how a change travels from an
issue to a release, who decides what, and how upstream work is carried over.
Coding conventions, the test rules and the review checklist are in
[AGENTS.md](AGENTS.md); they apply to every contributor.

## From issue to release

1. **Issue.** Every change starts with an issue that says what is wrong or
   missing and why it matters. Bugs name the NetBird version and the steps;
   features name the NetBird API fields or endpoints they use.
2. **Milestone.** Issues the next release will carry go into its milestone
   (`v0.2.0`, ...). Issues without a milestone are backlog.
3. **Pull request.** One pull request per purpose, with the PR template filled
   in, against `main`. When a change cannot be small, agree the split in the
   issue first and open the parts one after another: each part is opened
   against `main` once the part before it is merged, from a new branch cut
   from the updated `main`, so no pull request is based on another one's
   branch. Reference the issue with `Refs #N`, and use
   `Closes #N` only in the pull request that finishes it. Push fixes as new
   commits rather than rewriting a branch under review.
4. **CI.** The pull request must pass the checks the `main` ruleset requires:
   `Build` (`go mod tidy` without a diff, the build, and lint with and without
   the `e2e` tag), `generate` (`make generate` without a diff),
   `Unit and integration tests`, and `Acceptance tests (terraform)` and
   `Acceptance tests (opentofu)`, the acceptance suite with the newest Terraform
   and OpenTofu lines against the pinned NetBird version. `main` then runs the
   suite with every supported CLI line. `Acceptance tests (previous NetBird
   minor)` runs the suite against the newest release of the previous NetBird
   minor line; it is not a required check, but a failure there needs a fix or a
   stated reason before merging; its summary lists the tests skipped because
   they cover a feature that line lacks (see
   [Compatibility with NetBird](README.md#compatibility-with-netbird)). A pull
   request that changes only `README.md` starts none of these workflows, so its
   required checks never report and it cannot be merged; put such a change into
   a pull request that touches another file as well.
5. **Review.** Every pull request gets an independent review against the
   [review checklist](AGENTS.md#review-checklist) and is updated until no
   blocking finding is left. A finding is either fixed or answered with why it
   does not apply; problems that belong elsewhere become their own issues.
6. **Merge.** The owner merges with **Squash and merge**, the only method the
   `main` ruleset allows. The pull request becomes one commit on `main` whose
   subject defaults to the pull request title (the commit subject for a
   single-commit pull request) followed by `(#N)`, and whose body defaults to
   the messages of the branch's non-merge commits; the owner can edit both
   when merging. `main` history is never rewritten, and every commit on it is
   signed. After a merge, the other open pull requests are brought up to date
   by merging `main` into them, never by a rebase or force-push: fetch the
   remote that points at `arzner/terraform-provider-netbird` (for a fork,
   usually not `origin`) and run `git merge -S <remote>/main`.
7. **Release.** When a milestone is done, its changelog section
   `## [X.Y.Z] - date` is merged and the owner tags `vX.Y.Z` on `main`. The
   release workflow builds and signs the release and uses that section as the
   notes (see [Maintenance](README.md#maintenance)).

## Roles

- **Owner**: merges pull requests, tags releases, decides issues labelled
  `needs-decision`, and holds the release signing key.
- **Contributors**: open issues and pull requests, keep their pull requests
  green and up to date, and answer review findings. Contributions from anyone
  are welcome.

## Labels

| Label | Meaning |
| --- | --- |
| `bug` | Something does not work as documented. |
| `enhancement` | A new resource, attribute or behaviour. |
| `documentation` | Docs only. |
| `fork-infra` | CI, release, registry and repository process. |
| `upstream` | Tracks or ports an upstream issue or pull request. |
| `needs-decision` | Waits for the owner to choose between options stated in the issue. |
| `blocked-by-server` | Waits for a NetBird server fix. The issue names the server versions and source it was checked against, what the provider does meanwhile and what to change once the fix ships; it is re-checked on every NetBird version bump and kept open until then. |
| `netbird-latest` | Opened by the daily run when the acceptance suite fails against the newest NetBird release. The run closes every open issue with this label once the suite passes against the newest release or `go.mod` pins it. |

Labels go on issues; a pull request links its issue instead. GitHub's default
labels (`duplicate`, `invalid`, `wontfix`, `question`, `help wanted`,
`good first issue`) keep their usual meaning.

## Upstream

The fork started from
[netbirdio/terraform-provider-netbird](https://github.com/netbirdio/terraform-provider-netbird)
and stays open to it.

- **Upstream history is not merged.** The `main` rules allow only squash
  merges and require every commit to be signed, so upstream's history cannot
  be merged into `main`, and the fork keeps those rules
  ([#124](https://github.com/arzner/terraform-provider-netbird/issues/124)).
  Upstream changes come in by porting, one upstream commit or pull request at
  a time.
- **Porting an upstream change.** Check the fix against the NetBird source at
  the pinned version and against what the fork already does; port only what
  holds and is still missing, tests included. Cherry-pick with
  `git cherry-pick -S -x <commit>` so the commit keeps its author, names its
  origin and is signed. After resolving a conflict, check that the resolved
  message still has the `(cherry picked from commit ...)` line and add it only
  if it is missing. When the fork's code has diverged and the change is
  reworked or reimplemented, the commit is yours: name the upstream commit in
  the body (the `(cherry picked from commit ...)` line of a cherry-pick) and
  credit the human upstream author with a `Co-authored-by: Name <email>`
  trailer taken from the upstream commit; bots such as Dependabot get no
  trailer. GitHub turns a kept author into such a trailer on the squash merge;
  check that the squash message keeps both lines before merging. Link the
  upstream pull request in the issue and the pull request, and credit the
  author in the changelog entry. Changes on top of the port go in separate
  commits.
- **Recording the upstream base.** The changelog names the last upstream
  commit whose changes the fork carries (see each release's "Based on
  upstream" line). After a port, move it in `[Unreleased]` and say which
  upstream commits were ported and which the fork already covered.
- **Offering fixes back.** A fix that applies upstream as well is offered there
  as its own pull request against upstream `main`, written for that codebase.

## Commits

- Subjects and pull request titles use `[scope] Subject` (for example
  `[provider] ...`, `[tests] ...`, `[ci] ...`), short and imperative; either
  can become the subject of the squashed commit on `main`.
- The body gives the problem and the reason for the approach; the diff shows
  the rest. By default the squashed commit carries the messages of the
  branch's non-merge commits, so review fixes get real messages too.
- Commits are signed; see GitHub's guide to
  [signing commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits).
- User-visible changes get an entry in the `Unreleased` section of
  [CHANGELOG.md](CHANGELOG.md).
