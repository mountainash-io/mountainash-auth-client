# Candidate verification and publishing

Release operations for [mountainash-auth-client](README.md).

The coordinated development baseline is **0.1.0**. From the next release, internal
dependencies declare a floor of `>=0.1.0` without an upper cap. Source commits and
artifact hashes identify verification inputs; publication is a separate step.
Requires Python 3.12 or later.

## Dependency setup

CI uses the MountainAsh sibling-checkout convention for settings `>=0.1.0`.
The dependency
manifest is `.github/config/mountainash_dependencies.yml`. The checkout action
selects a matching source branch, falling back to the PR base branch or the manual
`fallback_branch` input (`main` on tag pushes), and installs dependencies from `temp/`.

Configure `CI_APP_ID` and `CI_APP_PRIVATE_KEY` for a GitHub App with read access to
the sibling repositories. Fork PRs do not receive these secrets;
run their dependency-backed checks only after review on a trusted branch.

PR checks run pytest/coverage, Ruff, Radon and installed typing on Python 3.12/3.13.
PRs targeting `main` also require a
`release/*` or `hotfix/*` source branch and build against siblings' `main` branches.
`test_github` and `build_github` use CI checkouts; the local `test` environment
continues to use adjacent sibling directories. Hatch's `UV_CONSTRAINT` and
`HATCH_SIBLINGS` environment variables select local dependency sources during
installation; see `requirements-hatch.txt`.

`build-and-release-package.yml` deliberately separates two checks. The
**development rehearsal** (`build-and-verify`) builds one wheel and sdist,
builds sibling wheels from the checked-out sources, and verifies the candidate
and sdist-derived wheel in fresh external Python 3.12 environments. Its evidence
contains install reports, `pip check`, module origins, sibling revisions/wheel
hashes, and full/direct SBOMs. Distribution artifacts contain only auth-client;
the sibling wheels remain development-rehearsal evidence.

The **public-only readiness gate** (`verify-public`, run on manual `verify_public=true` and before every publication) downloads those exact
wheel/sdist and evidence artifact IDs, rechecks their names and hashes, then
installs the original and an sdist-derived wheel in fresh temporary environments.
It permits public PyPI only for dependencies and build tools, including static and
backend-reported dynamic sdist build requirements with retained provenance reports;
it rejects missing or non-public install-report sources and never uses the sibling
wheelhouse. Its rebuilt wheel is verification evidence and is never published.

Public verification requires compatible PyPI wheels for dependencies and build tools. Source-only dependencies cannot pass and are not built implicitly; the candidate's own sdist is still rebuilt through the controlled path.

| Trigger | PyPI |
| --- | --- |
| Open or updated PR | No; build and verify only |
| Merged PR | No |
| Manual, default inputs | No; development rehearsal only |
| Manual, `verify_public=true` | No; public-only readiness rehearsal |
| Push of tag `v<__version__>` on a commit on `main` | Yes, after tag validation, public-only verification and `pypi` environment approval |

Merging a PR performs no release action: no tag, no GitHub release, and no push to any
wheels repository. Versions are the PEP 440 string in
`src/mountainash_auth_client/__version__.py` (for example `0.1.0`), set in the
`release/*` PR; CalVer and workflow-applied prerelease suffixes are retired. Manual
runs and pull requests never upload.

To rehearse public-only readiness without publishing anything, dispatch on any
allowed branch with `verify_public=true`:

```sh
gh workflow run build-and-release-package.yml --repo mountainash-io/mountainash-auth-client \
  --ref develop -f verify_public=true -f fallback_branch=develop
```

To publish to PyPI, after the promotion PR merges to `main`, tag the `main` commit
with `v` plus exactly `__version__` and push the tag, then approve the `pypi`
deployment:

```sh
../mountainash-central/05.devops/releases/shared/release.sh mountainash-auth-client   # checks, tags v<__version__> on main, follows the run, confirms PyPI
```

The tag push runs the workflow. `build-and-verify` first validates, before building,
that the tag equals `v` + `__version__`, that the tagged commit is an ancestor of
`origin/main`, and that the version is canonical PEP 440 (`str(Version(v)) == v`);
any failure stops the run. The publish job then requires the protected-environment
preflight and a successful public-only gate, and consumes the same verified artifact
IDs/hashes without rebuilding or overwriting existing releases. Post-publication
installation uses only `distribution==version` from public PyPI; no local sibling
distribution is accepted. Sibling dependencies resolve against `main` on tag pushes.
Configure a `pypi` GitHub environment requiring human reviewers and a deployment
policy of exactly one tag rule `v*` (no branch rules; the preflight job checks this),
plus PyPI Trusted Publishing for this repository, workflow filename
`build-and-release-package.yml`, and environment `pypi`. Release tags are never moved
or reused.

See the [shared release procedures](https://github.com/mountainash-io/mountainash-central/blob/main/05.devops/releases/shared/README.md)
for the distinction between development rehearsal, public-only readiness, and
actual publication.

**These packages remain unready and unpublished.** A public-only rehearsal may
correctly fail when a required MountainAsh dependency is absent from public PyPI;
it does not claim that an end-to-end public-PyPI install has succeeded.
