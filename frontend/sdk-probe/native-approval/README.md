# Native approval/dashboard (source candidate)

The generator adapts the real review and job state machine from approval.html, including the exact #110 scope presentation. It replaces the custom postMessage tool bridge with the official App SDK, uses SDK Buttons for the main action bar, and retains original private nonce, trusted event, pending freshness, immutable scope, backend decision and job callbacks. Legacy resource remains the default. There is no new approval store or synthetic authority. The old message-only fallback is retained; no SDK decision is resent via a different bridge. Exact transformation anchors fail if source changes.

From frontend/sdk-probe with the locked dependencies installed and Node v22.16.0:

```sh
npm test && npm run build
sha256sum -c bundle.sha256
node build-native-candidates.mjs
````

This produces candidate artifacts with bounded graph checks, exact existing third-party notices, no external assets, and two builds compared per kind. It does NOT approve them. Review full rendered dependency/CSS graph and license attribution, browser/host and security tests; only then set reviewed hashes in native-reviewed.json through a separately reviewed commit. verify-native-release.mjs rejects absent/mismatched hashes. Docker runtime packaging and live client acceptance remain separate gates. Never set HOMELAB_NATIVE_APPROVALS_ENABLED or HOMELAB_NATIVE_CENTER_ENABLED in production before accepted runtime artifacts and exact-head approval.
