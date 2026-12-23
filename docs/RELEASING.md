# Releasing S-len to PyPI (Trusted Publishing / OIDC)

S-len publishes via **PyPI Trusted Publishing** (`.github/workflows/publish.yml`), so no API tokens are stored in GitHub Secrets.

## One-Time Setup

1. Create a PyPI project (and optionally a TestPyPI project) for `slen-mcp` (CLI command stays `s-len`).
2. In **PyPI → Publishing → Add a new pending publisher**:
   - **Owner:** `Miran-m1r`
   - **Repository:** `s-len`
   - **Workflow name:** `publish.yml`
   - **Environment name:** `pypi` (and `testpypi` on TestPyPI)
3. In **GitHub → Settings → Environments**, create `pypi` (and optionally `testpypi`), adding required reviewers if desired.

## Cutting a Release

1. Update `version` in `pyproject.toml`, `_CLI_VERSION` in `src/tokdsl/cli.py`, and `CHANGELOG.md`.
2. Verify locally:
   ```bash
   python3 -m pytest -q
   python3 -m build
   python3 -m twine check --strict dist/*
   ```
3. Commit and push to `main`; wait for the 3-OS **CI** workflow (`ubuntu`, `macos`, `windows`) to turn green.
4. Tag and push:
   ```bash
   git tag -a v0.5.0 -m "S-len v0.5.0"
   git push origin v0.5.0
   ```
5. To dry-run on TestPyPI first, run **Actions → Publish to PyPI → Run workflow → `testpypi`**.

After publication, users can run:

```bash
pip install slen-mcp
# or zero-install MCP:
uvx --from slen-mcp s-len mcp --root /path/to/repo
```
