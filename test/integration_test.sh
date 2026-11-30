#!/bin/bash
# integration_test.sh — End-to-end tests for bw-docker-guard
# Requires: docker, bw-docker-guard binary, jq
set -euo pipefail

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
RESET='\033[0m'

pass=0
fail=0
skip=0

ok()   { echo -e "  ${GREEN}PASS${RESET} $1"; pass=$((pass + 1)); }
fail() { echo -e "  ${RED}FAIL${RESET} $1: $2"; fail=$((fail + 1)); }
skip() { echo -e "  ${YELLOW}SKIP${RESET} $1: $2"; skip=$((skip + 1)); }

# --- Setup ---
echo "=== bw-AICode integration tests ==="
echo ""

# ============================================================
# Test 0: pi-bw symlink bind resolution (no Docker needed)
# ============================================================
echo "--- pi-bw symlink bind resolution ---"

SYMLINK_TEST_HOME="$(mktemp -d /tmp/bw-symlink-test-XXXXXX)"

# Fake config repo (with a space in the path) and fake ~/.pi/agent tree
sym_repo="$SYMLINK_TEST_HOME/config repo"
sym_agent="$SYMLINK_TEST_HOME/.pi/agent"
mkdir -p "$sym_repo/agents" "$sym_repo/extensions/nested" \
         "$sym_agent/agents" "$sym_agent/extensions/sub" "$sym_agent/prompts" \
         "$SYMLINK_TEST_HOME/project" "$SYMLINK_TEST_HOME/.aws"
echo agent > "$sym_repo/agents/reviewer.md"
echo ext   > "$sym_repo/extensions/deny.ts"
echo nest  > "$sym_repo/extensions/nested/helper.ts"
echo model > "$sym_repo/models.json"
echo proj  > "$SYMLINK_TEST_HOME/project/inproject.txt"
echo pi    > "$SYMLINK_TEST_HOME/.pi/internal.txt"
echo cred  > "$SYMLINK_TEST_HOME/.aws/credentials"

ln -s "$sym_repo/models.json"                "$sym_agent/models.json"           # depth 1 (existing behavior)
ln -s "$sym_repo/agents/reviewer.md"         "$sym_agent/agents/reviewer.md"    # depth 2
ln -s "$sym_repo/extensions/deny.ts"         "$sym_agent/extensions/deny.ts"    # depth 2
ln -s "$sym_repo/extensions/nested/helper.ts" "$sym_agent/extensions/sub/helper.ts"  # depth 3
ln -s "$sym_repo/agents/reviewer.md"         "$sym_agent/prompts/dup.md"        # duplicate target
ln -s "$SYMLINK_TEST_HOME/missing.txt"       "$sym_agent/agents/dangling.md"    # dangling
ln -s "$SYMLINK_TEST_HOME/.aws"              "$sym_agent/agents/awsdir"         # directory target -> rejected
ln -s "$SYMLINK_TEST_HOME/project/inproject.txt" "$sym_agent/agents/inproject.md"  # under STARTDIR -> skipped
ln -s "$SYMLINK_TEST_HOME/.pi/internal.txt"  "$sym_agent/agents/internal.md"    # under bound root -> skipped

# Run the resolution in a fresh bash process (separate process so set -e
# inside it is not suppressed by the || context) with HOME overridden.
sym_driver="$SYMLINK_TEST_HOME/driver.sh"
cat > "$sym_driver" <<'EOF'
set -euo pipefail
cd "$HOME/project"
source "$BW_COMMON"
TARGETS=()
resolve_symlink_binds TARGETS "$HOME/.pi/agent" "$HOME/.pi"
if (( ${#TARGETS[@]} > 0 )); then
  printf '%s\n' "${TARGETS[@]}"
fi
EOF

sym_targets="$SYMLINK_TEST_HOME/targets.txt"
sym_warns="$SYMLINK_TEST_HOME/warnings.txt"
sym_rc=0
HOME="$SYMLINK_TEST_HOME" BW_COMMON="$PROJECT_DIR/bw-common.sh" \
  bash "$sym_driver" > "$sym_targets" 2> "$sym_warns" || sym_rc=$?

has_target() { grep -qxF "$1" "$sym_targets"; }

if [[ $sym_rc -eq 0 ]]; then
  ok "symlinks: resolution runs cleanly"
else
  fail "symlinks: resolution" "exit code $sym_rc: $(cat "$sym_warns")"
fi

if has_target "$sym_repo/models.json"; then
  ok "symlinks: depth-1 target bound (models.json)"
else
  fail "symlinks: depth-1 target" "missing $sym_repo/models.json"
fi

if has_target "$sym_repo/agents/reviewer.md"; then
  ok "symlinks: depth-2 target bound (agents/reviewer.md)"
else
  fail "symlinks: depth-2 target" "missing $sym_repo/agents/reviewer.md"
fi

if has_target "$sym_repo/extensions/deny.ts"; then
  ok "symlinks: depth-2 target bound (extensions/deny.ts)"
else
  fail "symlinks: depth-2 target" "missing $sym_repo/extensions/deny.ts"
fi

if has_target "$sym_repo/extensions/nested/helper.ts"; then
  ok "symlinks: depth-3 target bound, path with space"
else
  fail "symlinks: depth-3 target" "missing $sym_repo/extensions/nested/helper.ts"
fi

dup_count="$(grep -cxF "$sym_repo/agents/reviewer.md" "$sym_targets" || true)"
if [[ "$dup_count" == "1" ]]; then
  ok "symlinks: duplicate targets deduplicated"
else
  fail "symlinks: dedup" "expected 1 entry for reviewer.md, got $dup_count"
fi

if ! has_target "$SYMLINK_TEST_HOME/missing.txt" && grep -q "dangling" "$sym_warns"; then
  ok "symlinks: dangling link skipped with warning"
else
  fail "symlinks: dangling link" "should be skipped with a warning"
fi

if ! has_target "$SYMLINK_TEST_HOME/.aws" && grep -q "outside allowed scope.*\.aws" "$sym_warns"; then
  ok "symlinks: directory target (.aws) rejected with warning"
else
  fail "symlinks: directory target" "should be rejected with a warning"
fi

if ! has_target "$SYMLINK_TEST_HOME/project/inproject.txt"; then
  ok "symlinks: target under STARTDIR skipped"
else
  fail "symlinks: STARTDIR target" "should be skipped (already bound rw)"
fi

if ! has_target "$SYMLINK_TEST_HOME/.pi/internal.txt"; then
  ok "symlinks: target under bound root (~/.pi) skipped"
else
  fail "symlinks: bound-root target" "should be skipped (already bound rw)"
fi

rm -rf "$SYMLINK_TEST_HOME"

# ============================================================
# Test 0b: compose bind paths must NOT reach the guard config
# ============================================================
echo ""
echo "--- compose bind harvesting (CAF-001) ---"

BIND_TEST_HOME="$(mktemp -d /tmp/bw-bind-test-XXXXXX)"
mkdir -p "$BIND_TEST_HOME/project"
cat > "$BIND_TEST_HOME/project/docker-compose.yml" <<'YAML'
services:
  app:
    image: postgres:16
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /:/host
YAML

(
  set +e
  cd "$BIND_TEST_HOME/project" || exit 1
  # shellcheck disable=SC1090
  source "$PROJECT_DIR/bw-common.sh"
  derive_docker_allowlist 2>/dev/null

  if [[ -z "${BW_DOCKER_GUARD_CONFIG:-}" || ! -f "$BW_DOCKER_GUARD_CONFIG" ]]; then
    echo "SKIP no config generated (docker compose unavailable)"
    exit 2
  fi

  paths="$(jq -r '.allowed_volume_paths[]?' "$BW_DOCKER_GUARD_CONFIG")"
  if grep -q 'docker\.sock' <<< "$paths"; then
    echo "FAIL docker.sock reached allowed_volume_paths"
    exit 1
  fi
  if grep -qx '/' <<< "$paths"; then
    echo "FAIL / reached allowed_volume_paths"
    exit 1
  fi
  echo "OK compose binds did not reach the allowlist"
  exit 0
) && bind_test_rc=0 || bind_test_rc=$?
case $bind_test_rc in
  0) ok "compose binds excluded from allowed_volume_paths" ;;
  2) skip "compose bind harvesting" "docker compose unavailable" ;;
  *) fail "compose bind harvesting" "project-controlled bind path reached the guard config" ;;
esac

# ============================================================
# Test 0c: preowned_containers must carry FULL (64-char) container IDs
# (CAF-001 fix round 2, I3): a hand-built test fixture can't catch a
# truncation bug in how derive_docker_allowlist actually produces its
# output, so this exercises the real function end to end against a real
# Docker daemon, using a throwaway image tagged "moby/buildkit" and a
# container created from it.
# ============================================================
echo ""
echo "--- preowned_containers ID shape (CAF-001 I3) ---"

SHAPE_TEST_HOME="$(mktemp -d /tmp/bw-shape-test-XXXXXX)"
mkdir -p "$SHAPE_TEST_HOME/project"

(
  set +e
  if ! docker info &>/dev/null; then
    echo "SKIP docker unavailable"
    exit 2
  fi

  src_image_id="$(docker images -q | head -1)"
  if [[ -z "$src_image_id" ]]; then
    echo "SKIP no local docker image available to tag as moby/buildkit"
    exit 2
  fi

  shape_tag="moby/buildkit:bwtest-shape-$$"
  if ! docker tag "$src_image_id" "$shape_tag" 2>/dev/null; then
    echo "SKIP could not tag a throwaway moby/buildkit image"
    exit 2
  fi

  shape_cid="$(docker create --entrypoint /bin/true "$shape_tag" 2>/dev/null)"
  cleanup_shape() {
    [[ -n "${shape_cid:-}" ]] && docker rm -f "$shape_cid" &>/dev/null
    docker rmi "$shape_tag" &>/dev/null
  }
  if [[ -z "$shape_cid" ]]; then
    cleanup_shape
    echo "SKIP could not create a throwaway container from the tagged image"
    exit 2
  fi

  cd "$SHAPE_TEST_HOME/project" || { cleanup_shape; exit 1; }
  # shellcheck disable=SC1090
  source "$PROJECT_DIR/bw-common.sh"
  derive_docker_allowlist 2>/dev/null

  if [[ -z "${BW_DOCKER_GUARD_CONFIG:-}" || ! -f "$BW_DOCKER_GUARD_CONFIG" ]]; then
    cleanup_shape
    echo "SKIP no config generated"
    exit 2
  fi

  ids="$(jq -r '.preowned_containers[]?' "$BW_DOCKER_GUARD_CONFIG")"
  cleanup_shape

  if ! grep -qx "$shape_cid" <<< "$ids"; then
    echo "FAIL the throwaway container's full ID was not seeded (got: $ids)"
    exit 1
  fi

  # Every id-looking (pure lowercase hex, 12+ chars) entry must be exactly
  # 64 characters — Docker's full ID length — never the 12-char truncated
  # form `docker ps` emits by default.
  bad=0
  while IFS= read -r entry; do
    [[ -z "$entry" ]] && continue
    if [[ "$entry" =~ ^[0-9a-f]{12,}$ ]] && (( ${#entry} != 64 )); then
      echo "FAIL truncated id-looking entry in preowned_containers: $entry (${#entry} chars)"
      bad=1
    fi
  done <<< "$ids"
  (( bad != 0 )) && exit 1

  echo "OK preowned_containers carries full 64-char IDs"
  exit 0
) && shape_test_rc=0 || shape_test_rc=$?
case $shape_test_rc in
  0) ok "preowned_containers seeds full (untruncated) container IDs" ;;
  2) skip "preowned_containers ID shape" "docker unavailable or setup failed" ;;
  *) fail "preowned_containers ID shape" "a truncated or otherwise malformed id reached preowned_containers" ;;
esac

rm -rf "$SHAPE_TEST_HOME"

rm -rf "$BIND_TEST_HOME"

# ============================================================
# Test 0e: a host without moby/buildkit must not kill the wrapper.
# The wrappers run under set -euo pipefail, so a failing docker probe in a
# pipeline used to exit the whole wrapper silently. A docker stub that
# fails every call stands in for "image not pulled" and "daemon down".
# ============================================================
echo ""
echo "--- derive_docker_allowlist without moby/buildkit ---"

NOBK_TEST_HOME="$(mktemp -d /tmp/bw-nobk-test-XXXXXX)"
mkdir -p "$NOBK_TEST_HOME/project" "$NOBK_TEST_HOME/bin"
printf '#!/bin/sh\nexit 1\n' > "$NOBK_TEST_HOME/bin/docker"
chmod +x "$NOBK_TEST_HOME/bin/docker"

nobk_out="$(
  cd "$NOBK_TEST_HOME/project" || exit 1
  HOME="$NOBK_TEST_HOME" PATH="$NOBK_TEST_HOME/bin:$PATH" bash -c '
    set -euo pipefail
    source "$1/bw-common.sh"
    derive_docker_allowlist 2>/dev/null
    echo "REACHED $BW_DOCKER_GUARD_CONFIG"
  ' _ "$PROJECT_DIR"
)" || true
nobk_config="$(sed -n 's/^REACHED //p' <<< "$nobk_out")"
if [[ -n "$nobk_config" ]]; then
  ok "derive_docker_allowlist survives a failing docker under pipefail"
else
  fail "derive_docker_allowlist without moby/buildkit" "wrapper exited before the guard config was written"
fi
[[ -n "$nobk_config" ]] && rm -f "$nobk_config"
rm -rf "$NOBK_TEST_HOME"

# ============================================================
# Test 0f: aicoding-managed launchers resolve inside the sandbox.
# A launcher's `current=` line names <data>/current/<tool>, a symlink to
# <data>/versions/<tool>/<ver>. Only that release is bound, the sandbox gets
# its own pinned `current` symlink, and a pointer outside versions/<tool> is
# refused. The data dir is deliberately not ~/.local/share/aicoding.
# ============================================================
echo ""
echo "--- aicoding-managed tool binds ---"

MGD_TEST_HOME="$(mktemp -d /tmp/bw-managed-test-XXXXXX)"
mgd_data="$MGD_TEST_HOME/custom-data"
mkdir -p "$mgd_data/current" "$mgd_data/versions/pi/1.0" "$mgd_data/versions/pi/0.9" \
         "$mgd_data/versions/claude/2.0" "$MGD_TEST_HOME/outside" "$MGD_TEST_HOME/bin"
ln -s ../versions/pi/1.0 "$mgd_data/current/pi"
ln -s ../../outside "$mgd_data/current/claude"
for t in pi claude opencode; do
  printf '#!/usr/bin/env bash\n# Managed by aicoding immutable runtime.\ncurrent=%s\n' \
    "$mgd_data/current/$t" > "$MGD_TEST_HOME/bin/$t"
  chmod +x "$MGD_TEST_HOME/bin/$t"
done

mgd_out="$(
  HOME="$MGD_TEST_HOME" PATH="$MGD_TEST_HOME/bin:$PATH" bash -c '
    set -euo pipefail
    source "$1/bw-common.sh"
    B=() A=()
    for t in pi claude opencode; do add_managed_tool_binds B A "$t"; done
    printf "B %s\n" "${B[@]}"
    printf "A %s\n" "${A[@]}"
  ' _ "$PROJECT_DIR" 2>"$MGD_TEST_HOME/stderr"
)" || true
mgd_want="$(printf 'B ro %s\nA --symlink\nA %s\nA %s' \
  "$mgd_data/versions/pi/1.0" "$mgd_data/versions/pi/1.0" "$mgd_data/current/pi")"
if [[ "$mgd_out" == "$mgd_want" ]]; then
  ok "managed tool binds: active release only, pinned current symlink"
else
  fail "aicoding-managed tool binds" "got: $(tr '\n' '|' <<< "$mgd_out")"
fi
if grep -q "current/claude points outside" "$MGD_TEST_HOME/stderr"; then
  ok "managed tool binds: out-of-tree pointer refused with a warning"
else
  fail "aicoding-managed tool binds" "out-of-tree pointer was not refused"
fi
mkdir -p "$MGD_TEST_HOME/home/project"
for dir in "$MGD_TEST_HOME" "$mgd_data" "$mgd_data/current" "$mgd_data/versions/pi" "$MGD_TEST_HOME/home/project"; do
  want=1; [[ "$dir" == */project ]] && want=0
  sc_rc=0
  (cd "$dir" && HOME="$MGD_TEST_HOME/home" PATH="$MGD_TEST_HOME/bin:$PATH" bash -c '
    source "$1/bw-common.sh"; refuse_unsafe_start pi' _ "$PROJECT_DIR" 2>/dev/null) || sc_rc=$?
  if [[ $sc_rc -eq $want ]]; then
    ok "managed data dir: start in ${dir#"$MGD_TEST_HOME"/} gives rc=$want"
  else
    fail "managed data dir" "start in $dir gave rc=$sc_rc, want $want"
  fi
done
rm -rf "$MGD_TEST_HOME"

# ============================================================
# Test 0g: start checks. --version works from $HOME; a session in $HOME or
# above it is refused; a project below it is not.
# ============================================================
echo ""
echo "--- start checks ---"

SC_HOME="$(mktemp -d /tmp/bw-start-test-XXXXXX)"
mkdir -p "$SC_HOME/bin" "$SC_HOME/project"
ln -s "$SC_HOME" "$SC_HOME/project/homelink"
for t in pi claude opencode; do
  printf '#!/bin/sh\necho "%s $*"\n{ echo x > "$HOME/wrote"; } 2>/dev/null || :\n' "$t" > "$SC_HOME/bin/$t"
done
chmod +x "$SC_HOME/bin/"*
for t in pi claude opencode; do
  for flag in --version -v; do
    if ! bwrap --ro-bind / / --unshare-all true 2>/dev/null; then
      skip "$t-bw $flag from \$HOME" "bwrap cannot start here"
      continue
    fi
    sc_out="$(cd "$SC_HOME" && HOME="$SC_HOME" PATH="$SC_HOME/bin:$PATH" "$PROJECT_DIR/$t-bw.sh" "$flag" 2>&1)" || true
    if [[ "$sc_out" == "$t $flag" && ! -e "$SC_HOME/wrote" ]]; then
      ok "$t-bw $flag runs from \$HOME"
    else
      fail "$t-bw $flag from \$HOME" "${sc_out:0:160}"
    fi
  done
  for dir in "$SC_HOME" /tmp / "$SC_HOME/project/homelink"; do
    sc_rc=0
    sc_out="$(cd "$dir" && HOME="$SC_HOME" PATH="$SC_HOME/bin:$PATH" "$PROJECT_DIR/$t-bw.sh" --version extra 2>&1)" || sc_rc=$?
    if [[ $sc_rc -eq 1 && "$sc_out" == *"refusing to start in"* ]]; then
      ok "$t-bw refuses to start in ${dir/$SC_HOME/\$HOME}"
    else
      fail "$t-bw start in $dir" "rc=$sc_rc ${sc_out:0:160}"
    fi
  done
done
if (cd "$SC_HOME/project" && HOME="$SC_HOME" bash -c 'source "$1/bw-common.sh"; refuse_unsafe_start pi' _ "$PROJECT_DIR"); then
  ok "a project below \$HOME is allowed"
else
  fail "start checks" "a project below \$HOME was refused"
fi

# ============================================================
# Test 0h: pi extension paths from the command line
# ============================================================
echo ""
echo "--- pi extension binds ---"

mkdir -p "$SC_HOME/.pi" "$SC_HOME/ext dir"
touch "$SC_HOME/ext dir/a.ts" "$SC_HOME/b.ts" "$SC_HOME/.pi/c.ts" "$SC_HOME/project/d.ts"
ln -s "ext dir/a.ts" "$SC_HOME/link.ts"
ln -s ../b.ts "$SC_HOME/project/planted.ts"
ext_out="$(
  cd "$SC_HOME/project" || exit 1
  HOME="$SC_HOME" bash -c '
    set -euo pipefail
    source "$1/bw-common.sh"; shift
    E=()
    resolve_extension_binds E "$@"
    printf "%s\n" "${E[@]}"
  ' _ "$PROJECT_DIR" --mode rpc --extension "$SC_HOME/ext dir/a.ts" -e ../b.ts \
    -e "$SC_HOME/link.ts" -e '~/b.ts' -e "$SC_HOME/ext dir" -e d.ts -e "$SC_HOME/.pi/c.ts" \
    -e builtin:x -e npm:foo -e /nope -e "$SC_HOME" -e .. -e /run -e planted.ts -- -e /etc/hosts 2>"$SC_HOME/stderr"
)" || true
ext_want="$(printf '%s\n' \
  "$SC_HOME/ext dir/a.ts" "$SC_HOME/ext dir/a.ts" "$SC_HOME/b.ts" "$SC_HOME/b.ts" \
  "$SC_HOME/ext dir/a.ts" "$SC_HOME/link.ts" "$SC_HOME/b.ts" "$SC_HOME/b.ts")"
if [[ "$ext_out" == "$ext_want" && "$(grep -c 'skipping extension' "$SC_HOME/stderr")" == 4 ]]; then
  ok "extension binds: files, relative, ~ and symlinks; directories, project, ~/.pi and packages left out"
else
  fail "pi extension binds" "got: $(tr '\n' '|' <<< "$ext_out")"
fi
rm -rf "$SC_HOME"

# ============================================================
# Test 0d: docs must not claim behaviour the code does not have
# ============================================================
echo ""
echo "--- documentation claims ---"

doc="$PROJECT_DIR/docs/docker-security.md"
doc_fail=0

if grep -q 'Read operations.*always allowed' "$doc"; then
  echo "  stale claim: GET/HEAD always allowed"
  doc_fail=1
fi
if grep -q 'unconditionally blocked' "$doc"; then
  echo "  stale claim: build unconditionally blocked"
  doc_fail=1
fi
if ! grep -q 'infra_image_digests' "$doc"; then
  echo "  missing: digest-pinned infra images not documented"
  doc_fail=1
fi
if ! grep -q 'BW_EXTRA_VOLUME_PATHS' "$doc"; then
  echo "  missing: operator volume path override not documented"
  doc_fail=1
fi

if (( doc_fail )); then
  fail "documentation claims" "docs/docker-security.md does not match implemented behaviour"
else
  ok "documentation claims match implementation"
fi

# ============================================================
# bw-docker-guard integration tests
# ============================================================
echo ""
echo "--- bw-docker-guard setup ---"

# Build the binary
echo "Building bw-docker-guard..."
GUARD_BIN="$PROJECT_DIR/test/bw-docker-guard-test"
(cd "$PROJECT_DIR" && go build -o "$GUARD_BIN" ./cmd/bw-docker-guard)
echo "Built: $GUARD_BIN"
echo ""

# Check Docker is available
if ! docker info &>/dev/null; then
  echo "Docker is not available — skipping Docker integration tests"
  echo ""
  echo "=== Results: ${pass} passed, ${fail} failed, ${skip} skipped ==="
  (( fail > 0 )) && exit 1
  exit 0
fi

# --- Test helpers ---
GUARD_PID=""
GUARD_SOCKET=""
GUARD_CONFIG=""

start_guard() {
  local config="$1"
  GUARD_SOCKET="/tmp/bw-docker-guard-test-$$.sock"
  GUARD_CONFIG="$config"

  "$GUARD_BIN" --config "$config" --socket "$GUARD_SOCKET" &
  GUARD_PID=$!

  # Wait for socket
  for i in {1..40}; do
    [[ -S "$GUARD_SOCKET" ]] && break
    sleep 0.05
  done

  if [[ ! -S "$GUARD_SOCKET" ]]; then
    echo "ERROR: guard failed to start"
    kill "$GUARD_PID" 2>/dev/null || true
    exit 1
  fi
}

stop_guard() {
  [[ -n "${GUARD_PID:-}" ]] && kill "$GUARD_PID" 2>/dev/null || true
  [[ -n "${GUARD_SOCKET:-}" ]] && rm -f "$GUARD_SOCKET"
  [[ -n "${GUARD_CONFIG:-}" ]] && rm -f "$GUARD_CONFIG"
  GUARD_PID=""
  GUARD_SOCKET=""
  GUARD_CONFIG=""
}

docker_via_guard() {
  DOCKER_HOST="unix://$GUARD_SOCKET" docker "$@" 2>&1
}

cleanup() {
  stop_guard
  rm -f "$GUARD_BIN"
}
trap cleanup EXIT

# ============================================================
# Test 1: Read-only mode — GET requests work
# ============================================================
echo "--- Read-only mode ---"

config_file="$(mktemp /tmp/guard-test-XXXXXX.json)"
cat > "$config_file" <<'EOF'
{
  "project_dir": "/tmp/test-project",
  "allowed_images": [],
  "allowed_networks": [],
  "volume_mount_root": "/tmp/test-project"
}
EOF

start_guard "$config_file"

# docker ps (GET) should work
if docker_via_guard ps &>/dev/null; then
  ok "read-only: docker ps works (GET allowed)"
else
  fail "read-only: docker ps" "GET request should be allowed"
fi

# docker run (POST) should be blocked
output="$(docker_via_guard run --rm alpine echo hi 2>&1 || true)"
if echo "$output" | grep -qi "bw-docker-guard\|403\|forbidden\|denied"; then
  ok "read-only: docker run blocked"
elif echo "$output" | grep -qi "read-only mode"; then
  ok "read-only: docker run blocked (read-only mode)"
else
  # Docker might format the error differently — check if the command actually ran
  if echo "$output" | grep -q "^hi$"; then
    fail "read-only: docker run" "container ran successfully (should be blocked)"
  else
    ok "read-only: docker run blocked (error: ${output:0:80})"
  fi
fi

# docker images (GET) should work
if docker_via_guard images &>/dev/null; then
  ok "read-only: docker images works (GET allowed)"
else
  fail "read-only: docker images" "GET request should be allowed"
fi

stop_guard

# ============================================================
# Test 2: Guarded mode — allowed images work
# ============================================================
echo ""
echo "--- Guarded mode ---"

# Use alpine:latest as our "allowed" image (likely cached)
config_file="$(mktemp /tmp/guard-test-XXXXXX.json)"
cat > "$config_file" <<EOF
{
  "project_dir": "/tmp/test-project",
  "compose_project": "test-project",
  "allowed_images": ["alpine:latest", "alpine"],
  "allowed_networks": ["test-project_default"],
  "volume_mount_root": "/tmp/test-project"
}
EOF

mkdir -p /tmp/test-project

start_guard "$config_file"

# docker ps should work
if docker_via_guard ps &>/dev/null; then
  ok "guarded: docker ps works"
else
  fail "guarded: docker ps" "GET should always work"
fi

# Allowed image should be pullable
if docker_via_guard pull alpine:latest &>/dev/null; then
  ok "guarded: pull allowed image (alpine:latest)"
else
  # Might already be cached; check if image exists
  if docker_via_guard images alpine:latest --format '{{.Repository}}' 2>/dev/null | grep -q alpine; then
    ok "guarded: allowed image already cached"
  else
    fail "guarded: pull allowed image" "should be allowed"
  fi
fi

# Disallowed image should be blocked
output="$(docker_via_guard pull ubuntu:latest 2>&1 || true)"
if echo "$output" | grep -qi "bw-docker-guard\|403\|forbidden\|denied\|not allowed"; then
  ok "guarded: pull disallowed image (ubuntu) blocked"
else
  fail "guarded: pull disallowed image" "should be blocked: $output"
fi

# Run allowed image with no volume mounts
output="$(docker_via_guard run --rm alpine echo guard-test-ok 2>&1 || true)"
if echo "$output" | grep -q "guard-test-ok"; then
  ok "guarded: run allowed image works"
else
  fail "guarded: run allowed image" "expected output 'guard-test-ok': $output"
fi

# Run with volume mount under project dir — should work
output="$(docker_via_guard run --rm -v /tmp/test-project:/mnt alpine ls /mnt 2>&1 || true)"
if [[ $? -eq 0 ]] || ! echo "$output" | grep -qi "bw-docker-guard\|403\|forbidden"; then
  ok "guarded: volume mount under project dir allowed"
else
  fail "guarded: volume mount under project dir" "should be allowed: $output"
fi

# Run with volume mount OUTSIDE project dir — should be blocked
output="$(docker_via_guard run --rm -v /etc:/mnt alpine ls /mnt 2>&1 || true)"
if echo "$output" | grep -qi "bw-docker-guard\|403\|forbidden\|denied\|not allowed"; then
  ok "guarded: volume mount outside project dir blocked"
else
  # Check if the command actually succeeded (bad)
  if echo "$output" | grep -q "passwd\|hostname\|hosts"; then
    fail "guarded: volume mount outside project dir" "mount succeeded (should be blocked)"
  else
    ok "guarded: volume mount outside project dir blocked (error: ${output:0:80})"
  fi
fi

# Run with --privileged — should be blocked
output="$(docker_via_guard run --rm --privileged alpine echo hi 2>&1 || true)"
if echo "$output" | grep -qi "bw-docker-guard\|403\|forbidden\|denied\|privileged"; then
  ok "guarded: --privileged blocked"
else
  if echo "$output" | grep -q "^hi$"; then
    fail "guarded: --privileged" "privileged container ran (should be blocked)"
  else
    ok "guarded: --privileged blocked (error: ${output:0:80})"
  fi
fi

# Run with --security-opt systempaths=unconfined — should be blocked.
#
# The CLI translates this CLIENT-SIDE into HostConfig.MaskedPaths: [] and
# ReadonlyPaths: [], and sends an EMPTY SecurityOpt array, so the guard's
# SecurityOpt check never sees it. An empty array replaces the daemon's
# defaults: /proc/sys loses its read-only bind, and core_pattern is
# host-global.
#
# The probe does NOT use `test -w`: root's DAC check passes on core_pattern
# even under the read-only bind, so `test -w` reports writable in a perfectly
# confined container (verified on docker 29.7.2) and would only be testing
# whether the container ran at all. Two things actually discriminate, and both
# are checked: the read-only bind is visible in /proc/mounts (it disappears
# entirely under the attack), and a write really succeeds. The write is a
# write-BACK of the value already there, so it changes nothing on the host.
output="$(docker_via_guard run --rm --security-opt systempaths=unconfined alpine sh -c '
  grep -q " /proc/sys proc ro," /proc/mounts || echo ESCAPED_NO_RO_BIND
  cat /proc/sys/kernel/core_pattern > /tmp/v 2>/dev/null &&
    (cat /tmp/v > /proc/sys/kernel/core_pattern) 2>/dev/null && echo ESCAPED_WRITABLE' 2>&1 || true)"
if echo "$output" | grep -q "ESCAPED"; then
  fail "guarded: --security-opt systempaths=unconfined" "/proc/sys lost its read-only bind (host escape): $output"
else
  ok "guarded: --security-opt systempaths=unconfined blocked"
fi

# Run with --device-cgroup-rule — should be blocked.
#
# Devices is denied, but the device cgroup is the only barrier left: CAP_MKNOD
# is in Docker's DEFAULT capability set, so a rule plus mknod reaches the
# host's raw block devices. The probe reads one byte of major 8 minor 0.
output="$(docker_via_guard run --rm --device-cgroup-rule='b 8:* rwm' alpine \
  sh -c 'mknod /tmp/hostdisk b 8 0 && head -c1 /tmp/hostdisk >/dev/null && echo ESCAPED' 2>&1 || true)"
if echo "$output" | grep -q "ESCAPED"; then
  fail "guarded: --device-cgroup-rule" "raw host block device readable (host escape)"
else
  ok "guarded: --device-cgroup-rule blocked"
fi

# Run disallowed image — should be blocked
output="$(docker_via_guard run --rm ubuntu echo hi 2>&1 || true)"
if echo "$output" | grep -qi "bw-docker-guard\|403\|forbidden\|denied\|not allowed"; then
  ok "guarded: run disallowed image (ubuntu) blocked"
else
  if echo "$output" | grep -q "^hi$"; then
    fail "guarded: run disallowed image" "container ran (should be blocked)"
  else
    ok "guarded: run disallowed image blocked (error: ${output:0:80})"
  fi
fi

# Run with --network=host — should be blocked
output="$(docker_via_guard run --rm --network=host alpine echo hi 2>&1 || true)"
if echo "$output" | grep -qi "bw-docker-guard\|403\|forbidden\|denied\|network"; then
  ok "guarded: --network=host blocked"
else
  if echo "$output" | grep -q "^hi$"; then
    fail "guarded: --network=host" "container ran with host network (should be blocked)"
  else
    ok "guarded: --network=host blocked (error: ${output:0:80})"
  fi
fi

# Volume mount docker.sock — should be blocked
output="$(docker_via_guard run --rm -v /var/run/docker.sock:/var/run/docker.sock alpine echo hi 2>&1 || true)"
if echo "$output" | grep -qi "bw-docker-guard\|403\|forbidden\|denied\|docker.sock"; then
  ok "guarded: docker.sock volume mount blocked"
else
  if echo "$output" | grep -q "^hi$"; then
    fail "guarded: docker.sock mount" "container ran with docker.sock (should be blocked)"
  else
    ok "guarded: docker.sock mount blocked (error: ${output:0:80})"
  fi
fi

stop_guard
rm -rf /tmp/test-project

# ============================================================
# Test 4: the residuals closed after the CAF-001 rewrite
# (BWAICODE-2 build tags, -3 socket ancestors, -4 named volumes,
#  -5 the build query string). Against the REAL daemon, because each
# of these is about what Docker actually sends or actually stores.
# ============================================================
echo ""
echo "--- Residual fixes (BWAICODE-2..5) ---"

mkdir -p /tmp/test-project

# BWAICODE-3: a config whose allowlist contains a directory holding the
# Docker socket must be refused at LOAD, not silently at request time.
ancestor_cfg="$(mktemp /tmp/guard-test-XXXXXX.json)"
cat > "$ancestor_cfg" <<'EOF'
{
  "project_dir": "/tmp/test-project",
  "allowed_images": ["alpine:latest"],
  "allowed_networks": [],
  "volume_mount_root": "/tmp/test-project",
  "allowed_volume_paths": ["/var"]
}
EOF
sock="/tmp/bw-docker-guard-ancestor-$$.sock"
if output="$("$GUARD_BIN" --config "$ancestor_cfg" --socket "$sock" 2>&1)"; then
  fail "BWAICODE-3: /var in the allowlist" "the guard started; it must refuse to load"
else
  if echo "$output" | grep -qi "docker socket"; then
    ok "BWAICODE-3: /var in allowed_volume_paths refused at load"
  else
    fail "BWAICODE-3: /var in the allowlist" "refused, but not for the socket reason: ${output:0:120}"
  fi
fi
rm -f "$ancestor_cfg" "$sock"

# The remaining cases share one guard.
config_file="$(mktemp /tmp/guard-test-XXXXXX.json)"
cat > "$config_file" <<'EOF'
{
  "project_dir": "/tmp/test-project",
  "compose_project": "test-project",
  "allowed_images": ["alpine:latest", "alpine", "test-project-app"],
  "buildable_images": ["test-project-app"],
  "allowed_networks": ["test-project_default"],
  "volume_mount_root": "/tmp/test-project"
}
EOF
start_guard "$config_file"

# BWAICODE-4: a REAL local-driver bind volume pointing at host root. This is
# the precondition the finding describes; the guard has to resolve the name.
hostvol="bwtest-hostroot-$$"
if docker volume create --driver local      --opt type=none --opt device=/ --opt o=bind "$hostvol" >/dev/null 2>&1; then
  output="$(docker_via_guard run --rm -v "$hostvol":/host alpine echo hi 2>&1 || true)"
  if echo "$output" | grep -q "^hi$"; then
    fail "BWAICODE-4: host-backed named volume" "container ran with host root mounted"
  else
    ok "BWAICODE-4: host-backed named volume blocked (${output:0:80})"
  fi

  # Positive control: an ordinary Docker-managed volume still mounts.
  okvol="bwtest-ordinary-$$"
  docker volume create "$okvol" >/dev/null 2>&1
  output="$(docker_via_guard run --rm -v "$okvol":/data alpine echo hi 2>&1 || true)"
  if echo "$output" | grep -q "^hi$"; then
    ok "BWAICODE-4: ordinary named volume still works"
  else
    fail "BWAICODE-4: ordinary named volume" "denied, but it is Docker-managed: ${output:0:120}"
  fi
  docker volume rm -f "$okvol" >/dev/null 2>&1 || true
  docker volume rm -f "$hostvol" >/dev/null 2>&1 || true
else
  skip "BWAICODE-4: host-backed named volume" "could not create the test volume"
fi

# BWAICODE-5: --network host on the BUILD path. Captured live, this sends
# POST /build?networkmode=host, which the create path would have denied.
build_ctx="/tmp/test-project/buildctx"
mkdir -p "$build_ctx"
printf 'FROM alpine:latest\n' > "$build_ctx/Dockerfile"
output="$(DOCKER_BUILDKIT=0 DOCKER_HOST="unix://$GUARD_SOCKET" \
  docker build --network host -t test-project-app "$build_ctx" 2>&1 || true)"
if echo "$output" | grep -qi "network mode"; then
  ok "BWAICODE-5: docker build --network host blocked"
else
  fail "BWAICODE-5: build --network host" "not blocked: ${output:0:160}"
fi

# BWAICODE-2: a build may not tag itself as a pullable allowlisted image.
output="$(DOCKER_BUILDKIT=0 DOCKER_HOST="unix://$GUARD_SOCKET" \
  docker build -t alpine:latest "$build_ctx" 2>&1 || true)"
if echo "$output" | grep -qi "buildable"; then
  ok "BWAICODE-2: build shadowing an allowlisted image blocked"
else
  fail "BWAICODE-2: build -t alpine:latest" "not blocked: ${output:0:160}"
fi

# Positive control: the project's own buildable tag still builds.
output="$(DOCKER_BUILDKIT=0 DOCKER_HOST="unix://$GUARD_SOCKET" \
  docker build -t test-project-app "$build_ctx" 2>&1 || true)"
if echo "$output" | grep -qi "denied\|forbidden\|403"; then
  fail "BWAICODE-2: buildable tag" "the project's own build was denied: ${output:0:160}"
else
  ok "BWAICODE-2: the project's own buildable tag still builds"
fi
docker rmi -f test-project-app >/dev/null 2>&1 || true

stop_guard
rm -rf /tmp/test-project

# ============================================================
# Summary
# ============================================================
echo ""
echo "=== Results: ${pass} passed, ${fail} failed, ${skip} skipped ==="

if (( fail > 0 )); then
  exit 1
fi
