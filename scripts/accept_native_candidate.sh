#!/usr/bin/env bash
# Build the normal production runtime once, then test it without production
# credentials, volumes, host network, Docker socket or a running MCP listener.
# Usage: bash scripts/accept_native_candidate.sh COMMIT TREE [existing-image-id]
# Run from a fresh exact Git checkout or GitHub source archive.
set -euo pipefail

[[ $# -ge 2 && $# -le 3 ]]
commit="$1"
expected_tree="$2"
reuse=""
if [[ $# == 3 ]]; then reuse="$3"; fi
[[ "$commit" =~ ^[0-9a-f]{40}$ && "$expected_tree" =~ ^[0-9a-f]{40}$ ]]
if [[ -n "$reuse" ]]; then [[ "$reuse" =~ ^sha256:[0-9a-f]{64}$ ]]; fi
source_dir="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$source_dir"

# A temporary Git index verifies tracked archive contents, not a mutable
# branch name or ZIP filename. Never change a real checkout.
index_dir="$(mktemp -d)"
trap 'rm -rf -- "$index_dir"' EXIT
git init -q "$index_dir/repo"
actual_tree="$(GIT_DIR="$index_dir/repo/.git" GIT_WORK_TREE="$source_dir" \
    git -c core.autocrlf=false -c core.filemode=false add -f -- . &&
    GIT_DIR="$index_dir/repo/.git" GIT_WORK_TREE="$source_dir" git write-tree)"
[[ "$actual_tree" == "$expected_tree" ]] || {
    printf 'SOURCE_TREE_MISMATCH actual=%s expected=%s\n' "$actual_tree" "$expected_tree" >&2
    exit 1
}
printf 'SOURCE_TREE_OK commit=%s tree=%s\n' "$commit" "$actual_tree"

# Keep logs and artifacts outside the source/build context. Do not remove
# images or shared caches, modify existing services, or initialize Swarm.
evidence="$(mktemp -d "$HOME/homelab-candidate-$(printf %.8s "$commit").XXXXXX")"
printf 'EVIDENCE_DIR %s\n' "$evidence"
exec > >(tee "$evidence/acceptance.log") 2>&1
tag="homelab-mcp:candidate-$commit"
case "$(uname -m)" in
    aarch64) expected_arch=arm64 ;;
    x86_64) expected_arch=amd64 ;;
    *) echo "Unsupported native architecture"; exit 1 ;;
esac
[[ "$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')" == "linux/$expected_arch" ]]
printf 'NATIVE_ARCH %s\n' "$expected_arch"

if [[ -z "$reuse" ]]; then
    echo '[1/5] Build the normal production image (not a fixture)'
    docker build --target default-runtime \
        --label "org.opencontainers.image.revision=$commit" \
        --label "org.example.homelab.source-tree=$actual_tree" \
        --tag "$tag" .
    image="$(docker image inspect --format '{{.Id}}' "$tag")"
else
    echo '[1/5] Reuse explicitly selected candidate image'
    image="$reuse"
fi
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ ]]
[[ "$(docker image inspect --format '{{.Architecture}}' "$image")" == "$expected_arch" ]]
[[ "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")" == "$commit" ]]
[[ "$(docker image inspect --format '{{index .Config.Labels "org.example.homelab.source-tree"}}' "$image")" == "$actual_tree" ]]
printf 'CANDIDATE_IMAGE %s %s %s\n' "$image" "$expected_arch" "$commit"
printf '%s\n' "$image" > "$evidence/image-id.txt"
printf '%s\n' "$actual_tree" > "$evidence/tree.txt"

# All test processes are disposable, use the actual locked image, and have
# no access to live /data, SSH keys, inventory tokens or host network.
run_python() {
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
        -e PYTHONDONTWRITEBYTECODE=1 --entrypoint python "$@"
}
echo '[2/5] Entire source unit suite with locked runtime dependencies'
run_python --mount "type=bind,source=$source_dir,target=/source,readonly" \
    --workdir /source -e DATA_DIR=/tmp/homelab-source-tests "$image" \
    -m unittest discover -s tests -v
echo 'SOURCE_TESTS_OK'

echo '[3/5] Actual packaged server, security, OAuth and approval regressions'
run_python --mount "type=bind,source=$source_dir/tests/runtime_security.py,target=/app/runtime_security.py,readonly" \
    --mount "type=bind,source=$source_dir/tests/runtime_oauth_lifecycle.py,target=/app/runtime_oauth_lifecycle.py,readonly" \
    --mount "type=bind,source=$source_dir/tests/runtime_oauth_revocation.py,target=/app/runtime_oauth_revocation.py,readonly" \
    "$image" -m unittest runtime_security runtime_oauth_lifecycle runtime_oauth_revocation runtime_web_review -v
run_python "$image" -m pip check
run_python "$image" -m pip freeze --all > "$evidence/resolved-python-dependencies.txt"
python3 - "$source_dir/requirements.baseline.txt" "$evidence/resolved-python-dependencies.txt" <<'PY'
import re,sys
def parse(path):
    return {re.sub(r"[-_.]+","-",n).lower():v for n,v in
            (line.strip().split("==") for line in open(path) if line.strip() and not line.startswith("#"))}
assert parse(sys.argv[1])==parse(sys.argv[2]), "Installed dependency inventory differs from baseline"
print("DEPENDENCY_INVENTORY_OK")
PY
echo 'PACKAGED_RUNTIME_TESTS_OK'

echo '[4/5] Export and verify exact packaged SDK artifacts'
mkdir "$evidence/widgets"
container="$(docker create --network none "$image")"
trap 'docker rm "$container" >/dev/null 2>&1 || true; rm -rf -- "$index_dir"' EXIT
for kind in approval dashboard center; do
    for ext in html sha256; do
        docker cp "$container:/app/native_$kind.$ext" "$evidence/widgets/"
    done
done
docker cp "$container:/app/candidate-manifest.json" "$evidence/widgets/"
docker cp "$container:/app/THIRD_PARTY_NOTICES.txt" "$evidence/widgets/"
docker cp "$container:/app/THIRD_PARTY_NOTICES.sha256" "$evidence/widgets/"
sha256sum -c THIRD_PARTY_NOTICES.sha256
cmp THIRD_PARTY_NOTICES.txt "$evidence/widgets/THIRD_PARTY_NOTICES.txt"
docker rm "$container" >/dev/null
trap 'rm -rf -- "$index_dir"' EXIT
python3 - "$evidence/widgets" <<'PY'
import hashlib,json,pathlib,sys
root=pathlib.Path(sys.argv[1])
manifest=json.loads((root/"candidate-manifest.json").read_text())
assert set(manifest)=={"approval","dashboard","center"}
for kind,entry in manifest.items():
    data=(root/f"native_{kind}.html").read_bytes()
    digest=hashlib.sha256(data).hexdigest()
    assert digest==entry["sha256"]==(root/f"native_{kind}.sha256").read_text().strip()
    assert len(data)==entry["bytes"]
    print("WIDGET",kind,digest,len(data))
PY
echo 'PACKAGED_WIDGETS_OK'

echo '[5/5] Optional local browser regression (no global install)'
if python3 -c 'import playwright.sync_api' >/dev/null 2>&1; then
    python3 tests/browser_native_candidates.py "$evidence/widgets"
    echo 'BROWSER_TESTS_OK'
else
    echo 'BROWSER_TESTS_NOT_RUN: Playwright unavailable on host; exact widgets retained for separate browser test'
fi
printf 'OFFLINE_CANDIDATE_ACCEPTANCE_OK commit=%s image=%s evidence=%s\n' "$commit" "$image" "$evidence"
echo 'No service deployed. Actual ChatGPT/OAuth, other architecture, browser if skipped, full CI and rollback still require acceptance.'
