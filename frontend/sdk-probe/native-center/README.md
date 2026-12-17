# Native Control Center source (not accepted for runtime)

Uses the exact existing SDK lock, the official App bridge and Apps SDK UI Button/Badge components. Reads stored infrastructure snapshot pages only. CUP age/provenance remains independent; stale CUP is historical only. No mutation, selection-as-approval, auto-refresh, new monitor, or raw source/log/config dump. Read-only data callback is app-visible and does not remount the resource.

From frontend/sdk-probe, in the existing pinned Node environment:
- npm ci --ignore-scripts --no-audit --no-fund --registry=https://registry.npmjs.org/
- node --test native-center/model.test.mjs
- npm exec --offline -- vite build --config vite.center.config.mjs
- node sanitize-bundle.mjs native-center/dist/index.html
- Review native-center/graph.json and raw SHA256 against the existing audited distribution graph; retain exact reviewed license texts; verify no external assets, one build marker, deterministic second build. Do not copy the candidate into the runtime or set its reviewed digest until the new graph, notices, and final artifact are reviewed.

Runtime registration is explicit and fail-closed. It requires a reviewed native_center.html and native_center.sha256 in the image. No accepted digest yet. Production defaults stay unchanged. Actual ChatGPT rendering, authenticated wire, native AMD64/ARM64, and integrated preview isolation not proven.
