# Widget build (MCP Apps / OpenAI Apps SDK)

Source for the native widgets (approval card, job dashboard, Control Center) and
the SDK probe page. The Docker build compiles them with Node 22.16.0 and npm
10.9.2 from the locked `package-lock.json`, offline after `npm ci`, and checks
reproducibility:

- `append-notices.mjs` pins the SHA-256 of the sanitized probe bundle before
  third-party notices are appended; `bundle.sha256` pins the final bundle.
- `build-native-candidates.mjs` builds the native widgets and asserts the probe
  hash; `verify-native-release.mjs` compares candidates with
  `native-reviewed.json`.

After changing widget source, rebuild with the same Node/npm versions and update
both pinned hashes in the same commit. Third-party licenses are embedded in the
bundle (see `THIRD_PARTY_NOTICES.txt`).
