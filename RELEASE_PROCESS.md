# Release Process

* bump version in `src/pqc_utils/__init__.py`
* update CHANGELOG.md
* Create PR, merge
* Tag and push the version:

  ```bash
  VERSION=...
  git tag v${VERSION?}
  git push --tags origin
  ```

* Create a release on GitHub
