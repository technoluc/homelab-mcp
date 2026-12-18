# Contributing

- Branches: `main` (release-ready), `staging` (integration), `feat/*` for each change.
- Open a pull request into `main`; CI and the privacy scan must pass. Releases are tagged from `main` and publish a versioned image; deployments pin an image digest and never follow a branch automatically.
- Run `HOMELAB_CONFIG=tests/fixtures/homelab.json python -m unittest discover -s tests` and `docker build .` locally before pushing.
- Run `python3 scripts/privacy_check.py .` (CI runs it too, plus gitleaks). Keep any installation denylist outside the repository and pass it with `--denylist`.
- Before every push run the local gate `python3 scripts/prepush_gate.py --denylist <file outside the repo>` (gitleaks 8.28.0 and Docker required; any missing check fails). It scans the tree, all refs and the Docker build context and never prints matched values. It is mandatory for every agent and worktree; run it automatically with `git config core.hooksPath scripts/git-hooks` (one setting for all worktrees). The denylist is `PRIVACY_DENYLIST`, or by default `${XDG_CONFIG_HOME:-~/.config}/homelab-mcp/privacy-denylist.txt`. Generate the denylist from your private configuration repository, never here. Tests only use the synthetic fixture world (`tests/fixtures/homelab.json`, 192.168.40.0/24, RFC 2606 names).
- Keep the tool catalog stable: a change to a tool name, input schema or description is a public contract change; mention it in the pull request and update the skill.
- Never commit real hostnames, addresses, domains, identifiers, logs or secrets. Use the fictional fixture.
