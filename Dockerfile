# Build locked, self-contained SDK widgets. No Node tooling in the runtime image.
FROM node:22.16.0-bookworm-slim@sha256:048ed02c5fd52e86fda6fbd2f6a76cf0d4492fd6c6fee9e2c463ed5108da0e34 AS sdk-builder
RUN mkdir -p /home/node/sdk-probe && chown node:node /home/node/sdk-probe
WORKDIR /home/node/sdk-probe
USER node
# Create searchable directories independently of COPY --chmod file modes.
RUN mkdir -p -m 0755 src native-approval native-center && chmod 0755 src native-approval native-center
COPY --chown=node:node --chmod=0644 frontend/sdk-probe/package.json frontend/sdk-probe/package-lock.json ./
RUN test "$(node --version)" = v22.16.0 && test "$(npm --version)" = 10.9.2 && npm ci --ignore-scripts --no-audit --no-fund --registry=https://registry.npmjs.org/
COPY --chown=node:node --chmod=0644 frontend/sdk-probe/.gitignore frontend/sdk-probe/controller.mjs frontend/sdk-probe/controller.test.mjs frontend/sdk-probe/index.html frontend/sdk-probe/vite.config.mjs frontend/sdk-probe/sanitize-bundle.mjs frontend/sdk-probe/verify-bundle.mjs frontend/sdk-probe/append-notices.mjs frontend/sdk-probe/bundle.sha256 ./
COPY --chown=node:node --chmod=0644 frontend/sdk-probe/src/main.jsx frontend/sdk-probe/src/styles.css ./src/
RUN --network=none test -x src && test -r src/main.jsx && test -r src/styles.css && npm test && npm run build && sha256sum -c bundle.sha256

# Build all widgets twice and record deterministic artifact hashes.
FROM sdk-builder AS native-candidates
COPY --chown=node:node --chmod=0644 approval.html /home/approval.html
COPY --chown=node:node --chmod=0644 frontend/sdk-probe/guarded-transport.mjs frontend/sdk-probe/guarded-transport.test.mjs ./
COPY --chown=node:node --chmod=0644 frontend/sdk-probe/native-approval/prepare.mjs ./native-approval/prepare.mjs
COPY --chown=node:node --chmod=0644 frontend/sdk-probe/native-center/index.html frontend/sdk-probe/native-center/main.jsx frontend/sdk-probe/native-center/styles.css frontend/sdk-probe/native-center/model.mjs frontend/sdk-probe/native-center/model.test.mjs ./native-center/
COPY --chown=node:node --chmod=0644 frontend/sdk-probe/vite.approval.config.mjs frontend/sdk-probe/vite.center.config.mjs frontend/sdk-probe/build-native-candidates.mjs ./
RUN --network=none test -x native-approval && test -r native-approval/prepare.mjs && test -x native-center && test -r native-center/main.jsx && test -r native-center/styles.css && node --test guarded-transport.test.mjs && node build-native-candidates.mjs
FROM scratch AS candidate-export
COPY --from=native-candidates /home/node/sdk-probe/native-candidates/ /
FROM native-candidates AS reviewed-widgets
COPY --chown=node:node --chmod=0644 frontend/sdk-probe/native-reviewed.json frontend/sdk-probe/verify-native-release.mjs ./
RUN --network=none node verify-native-release.mjs

FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b AS production-base
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client ca-certificates && rm -rf /var/lib/apt/lists/* && useradd -u 10001 -m app && mkdir /data && chown app:app /data
WORKDIR /app
COPY --chmod=0644 requirements-linux-amd64.lock requirements-linux-arm64.lock ./
RUN set -eu; \
    case "$(uname -m)" in x86_64) lock=requirements-linux-amd64.lock ;; aarch64) lock=requirements-linux-arm64.lock ;; *) echo "Unsupported architecture" >&2; exit 1 ;; esac; \
    python -c 'import importlib.metadata as m; assert m.version("pip") == "25.0.1"'; \
    python -m pip --isolated install --disable-pip-version-check --no-cache-dir --only-binary=:all: --require-hashes --index-url https://pypi.org/simple -r "$lock"; \
    python -m pip check
COPY --chmod=0644 native_center.py native_widget_views.py native_specialists.py native_service_manager.py native_igir.py transfer_control.py ./
COPY --chmod=0644 auth_config.py client_compat.py core.py homelab_config.py job_resources.py shell_transport.py output_store.py queue_policy.py routine_ops.py routine_archive_ops.py routine_test_ops.py nas_ops.py readonly_ops.py workflow_ops.py performance_ops.py latency_ops.py diagnostics.py diagnostics_extended.py server.py widget_resources.py approve.py approval.html coolify_ops.py coolify_provision.py coolify_app_config.py coolify_app_lifecycle.py coolify_dns.py coolify_deployments.py cup_ops.py batch_ops.py infra_ops.py topology_ops.py proxmox_ops.py proxmox_guest.py proxmox_guest_action.py onboarding.py proxmox_power.py container_cleanup.py secret_entry.py secret_sinks.py provider_delivery.py app_routines.py readonly_exec.py container_tests.py arcane_ops.py topology_correlation.py network_discovery.py inventory_secrets.py mobile_review.py web_upload.py prompts.py file_ops.py upload_store.py export_store.py transfer_page.py transfer_session.py transfer_session_remote.py proxmox_provision.py proxmox_transport.py action_intent.py ./
# Only the verified SDK artifact replaces the read-only probe in the image.
# The historical manual probe remains in source for compatibility regression tests.
COPY --from=sdk-builder --chmod=0644 /home/node/sdk-probe/dist/index.html ./mobile_probe.html
COPY --from=sdk-builder --chmod=0644 /home/node/sdk-probe/bundle.sha256 ./sdk_probe.sha256
RUN mkdir -p -m 0755 skills/homelab-mcp/agents skills/homelab-mcp/references && chmod 0755 skills skills/homelab-mcp skills/homelab-mcp/agents skills/homelab-mcp/references
COPY --chmod=0644 skill_catalog.py plugin.json ./
COPY --chmod=0644 skills/homelab-mcp/SKILL.md ./skills/homelab-mcp/
COPY --chmod=0644 skills/homelab-mcp/agents/openai.yaml ./skills/homelab-mcp/agents/
COPY --chmod=0644 skills/homelab-mcp/references/approvals.md skills/homelab-mcp/references/deployments.md skills/homelab-mcp/references/diagnostics.md skills/homelab-mcp/references/infrastructure.md skills/homelab-mcp/references/tool-selection.md skills/homelab-mcp/references/troubleshooting.md ./skills/homelab-mcp/references/
COPY --chmod=0644 tests/runtime_web_review.py tests/runtime_coolify_provision.py ./
# Software identity of release builds (release.yml passes the tagged commit); empty for local builds.
ARG HOMELAB_SOFTWARE_COMMIT=
ENV HOMELAB_SOFTWARE_COMMIT=${HOMELAB_SOFTWARE_COMMIT}
LABEL org.opencontainers.image.revision="${HOMELAB_SOFTWARE_COMMIT}"
USER app
RUN --network=none test -r skills/homelab-mcp/SKILL.md && test -r skills/homelab-mcp/agents/openai.yaml && test -r skills/homelab-mcp/references/tool-selection.md
EXPOSE 8000
CMD ["python","server.py"]

# Explicit legacy build target for compatibility testing. Production rollback uses the previous accepted image.
FROM production-base AS legacy-runtime

# Same production server and adapters, with the deterministic SDK artifacts.
# Building a candidate is not release approval: CI, browser review and owner exact-SHA approval remain required.
FROM production-base AS native-runtime
COPY --from=native-candidates --chmod=0644 /home/node/sdk-probe/native-candidates/native_approval.html /home/node/sdk-probe/native-candidates/native_approval.sha256 /home/node/sdk-probe/native-candidates/native_dashboard.html /home/node/sdk-probe/native-candidates/native_dashboard.sha256 /home/node/sdk-probe/native-candidates/native_center.html /home/node/sdk-probe/native-candidates/native_center.sha256 /home/node/sdk-probe/native-candidates/candidate-manifest.json /home/node/sdk-probe/native-candidates/THIRD_PARTY_NOTICES.txt /home/node/sdk-probe/native-candidates/THIRD_PARTY_NOTICES.sha256 ./
# Preserve the existing Compose target name; no new operator setting required.
FROM native-runtime AS default-runtime
