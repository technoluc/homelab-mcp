# Dependencies

The runtime targets Python 3.12 on Linux amd64 and arm64.

- `requirements.txt` names the direct dependency; `requirements-linux-amd64.lock` and `requirements-linux-arm64.lock` pin every wheel with SHA-256 and are installed with `--require-hashes --only-binary=:all:`. `requirements.baseline.txt` is the reviewed resolution the locks were generated from.
- Base images (`python:3.12-slim`, `node:22.16.0-bookworm-slim`) are pinned by digest in the Dockerfile; the widget build uses the locked `frontend/sdk-probe/package-lock.json`.
- The `dependency-lock` workflow regenerates the locks on native runners, checks both architectures and fails on drift.
- This controls Python and npm resolution and the base image, not bit-for-bit reproducibility of the final image: Debian packages (`openssh-client`, `ca-certificates`) still come from mutable apt repositories.

Update dependencies in a dedicated pull request: regenerate the locks, review the diff, run the full test suite and the Docker build.
