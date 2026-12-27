# Releasing

Releases are made by pushing a version tag. The [Release workflow](.github/workflows/release.yml)
then builds the package, checks it, creates a GitHub Release with the wheel and
source archive attached, and publishes to PyPI when that is enabled.

## Every release

1. Update `__version__` in `src/webaudit/__init__.py` and add a `## [x.y.z] - YYYY-MM-DD`
   section to `CHANGELOG.md`. Merge to `main` with CI green.
2. Tag the merge commit and push the tag:

   ```bash
   git tag -a v2.5.0 -m "webaudit-kit 2.5.0"
   git push origin v2.5.0
   ```

3. Watch the *Release* workflow. If the tag and `__version__` differ, it stops
   before publishing anything.

The release notes are the changelog section for that version.

## One-time PyPI setup (trusted publishing, no API token)

PyPI publishing stays off until this is done; GitHub Releases work without it.

1. Sign in to <https://pypi.org> (create an account and turn on two-factor
   authentication if needed).
2. Go to *Your projects → Publishing → Add a new pending publisher* and enter:
   - PyPI project name: `webaudit-kit`
   - Owner: `Tonystark300398`
   - Repository: `webaudit-kit`
   - Workflow name: `release.yml`
   - Environment: `pypi`
3. In the GitHub repository, create the environment `pypi`
   (*Settings → Environments*); adding yourself as a required reviewer makes every
   upload wait for your approval.
4. Set the repository variable `PUBLISH_TO_PYPI` to `true`
   (*Settings → Secrets and variables → Actions → Variables*).

The next tag then publishes to PyPI as well, and users can run
`pip install "webaudit-kit[all]"`.
