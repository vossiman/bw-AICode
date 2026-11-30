# bw-common.sh — Shared bind definitions and builder for bwrap sandbox scripts
# Sourced by claude-bw.sh and opencode-bw.sh. Not executable.

STARTDIR="$(pwd)"

# Auto-detect local virtualenv (.venv) in the current directory
BW_VENV_PATH=""
if [[ -x "$STARTDIR/.venv/bin/python" ]]; then
  BW_VENV_PATH="$STARTDIR/.venv"
fi

# --- Shared bind definitions ---
# Format: "mode source [dest]"
#   ro      = read-only bind (--ro-bind), skip if source missing
#   rw      = read-write bind (--bind), skip if source missing
#   rw!     = mkdir -p source, then read-write bind
#   rw!PERM = mkdir -p source + chmod PERM, then read-write bind (e.g. rw!700)
# If dest is omitted, defaults to source.
COMMON_BINDS=(
  # System (read-only)
  "ro /usr"
  "ro /lib"
  "ro /lib64"
  "ro /bin"
  "ro /sbin"
  "ro /etc"

  # WSL2: /etc/resolv.conf -> /mnt/wsl/resolv.conf — bind the target so DNS works
  "ro /mnt/wsl/resolv.conf"

  # Linuxbrew
  "ro /home/linuxbrew"

  # Project directory (pwd at launch) — the ONLY writable project area
  "rw $STARTDIR"

  # Git config + SSH keys (read-only — push needs key access)
  "ro $HOME/.gitconfig"
  "ro $HOME/.config/git"
  "ro $HOME/.config/gh"
  "ro $HOME/.ssh"

  # User-local binaries (e.g. claude CLI)
  "ro $HOME/.local/bin"

  # Node / npm / pnpm
  "ro $HOME/.npm-global"
  "ro $HOME/.npmrc"
  "rw $HOME/.npm"
  "rw $HOME/.local/share/pnpm"

  # Playwright / Chrome
  "rw $HOME/.cache/ms-playwright"
  "ro /opt/google"

  # Python / uv
  "ro $HOME/python3.14"
  "rw $HOME/.local/share/uv"
  "rw $HOME/.cache/uv"
)

# --- Overlay bind definitions ---
# These target paths under /tmp or /run and must be placed AFTER --tmpfs /tmp
# and --tmpfs /run in the bwrap command, otherwise the tmpfs hides them.
COMMON_OVERLAY_BINDS=(
  # Docker API: accessed via bw-docker-guard proxy (Unix socket) or raw socket
  # (--full-docker). The guard socket is added dynamically by start_docker_guard().

  # X11 display socket — needed for GUI apps (e.g. Playwright/Chrome)
  "ro /tmp/.X11-unix"

  # D-Bus sockets — Chrome and other GUI apps need these
  "ro /run/dbus"
  "ro /run/user/$(id -u)/bus"

  # systemd runtime — skip if not present
  "ro /run/systemd"

  # Avahi mDNS socket — needed to resolve .local hostnames (e.g. SSH)
  "ro /run/avahi-daemon/socket"
)

# --- Builder function ---
# Takes two arguments: name of input binds array, name of output args array.
# Reads from the input array, populates the output array with bwrap flags.
# Usage: build_bwrap_args BINDS BWRAP_ARGS
build_bwrap_args() {
  local -n _binds=$1
  local -n _args=$2
  _args=()
  for entry in "${_binds[@]}"; do
    read -r mode src dest <<< "$entry"
    [[ -z "$dest" ]] && dest="$src"
    case "$mode" in
      rw!*)
        local perm="${mode#rw!}"
        mkdir -p "$src"
        [[ -n "$perm" ]] && chmod "$perm" "$src"
        ;;
      ro|rw) [[ -e "$src" ]] || continue ;;
    esac
    case "$mode" in
      ro)    _args+=(--ro-bind "$src" "$dest") ;;
      rw|rw!*) _args+=(--bind "$src" "$dest") ;;
    esac
  done
}

# --- aicoding-managed tool releases ---
# aicoding installs each tool as a launcher (e.g. ~/.local/bin/<tool>) whose
# `current=` line names <data>/current/<tool>, a symlink to
# <data>/versions/<tool>/<ver>. Bind only that one release read-only, and give
# the sandbox its own `current` symlink pinned to it: binding the live pointer
# would break the launcher inside the sandbox once aicoding activates a newer
# release mid-session. A target outside <data>/versions/<tool> is refused.
# No-op when the tool is not aicoding-managed.
# Usage: add_managed_tool_binds BINDS EXTRA_ARGS tool
add_managed_tool_binds() {
  local -n _mbinds=$1 _margs=$2
  local tool=$3 launcher current root release
  launcher="$(command -v "$tool")" || return 0
  [[ -f "$launcher" ]] || return 0
  grep -qx '# Managed by aicoding immutable runtime\.' "$launcher" || return 0
  current="$(sed -n 's/^current=//p' "$launcher" | head -n 1)"
  [[ "$current" == /* && -L "$current" ]] || return 0
  root="$(readlink -f "$(dirname "$(dirname "$current")")/versions/$tool")" || return 0
  release="$(readlink -f "$current")" || return 0
  if [[ -z "$root" || ! -d "$release" || "$(dirname "$release")" != "$root" ]]; then
    echo "[bw] Warning: $current points outside $root; not binding it" >&2
    return 0
  fi
  _mbinds+=("ro $release")
  _margs+=(--symlink "$release" "$current")
}

# --- Start checks ---
# Callers such as T3 Code health-check a wrapper with a bare `--version` from
# $HOME. Run that in a minimal sandbox instead of the project one: the whole
# filesystem read-only, no network, and no runtime sockets. opencode opens a
# log file even for --version, so XDG state goes to the private tmpfs.
# Usage: exec_version_probe tool "$@"
exec_version_probe() {
  local tool=$1 bin
  shift
  [[ $# -eq 1 && ( "$1" == --version || "$1" == -v ) ]] || return 0
  bin="$(command -v "$tool")" || { echo "Error: $tool not found in PATH" >&2; exit 1; }
  exec bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /run --unshare-all \
    --setenv XDG_DATA_HOME /run/probe --setenv XDG_STATE_HOME /run/probe \
    --setenv XDG_CACHE_HOME /run/probe --setenv XDG_CONFIG_HOME /run/probe \
    --die-with-parent --chdir / "$(realpath -s -- "$bin")" "$1"
}

# The start directory is bound read-write. Refuse one that would expose every
# dotfile and credential ($HOME or above), or that would let a session change
# which release the host's aicoding launcher runs (the aicoding data dir).
# Usage: refuse_unsafe_start tool
refuse_unsafe_start() {
  local tool=$1 start home launcher current data
  start="$(pwd -P)"
  home="$(readlink -f "$HOME")"
  if [[ "$home/" == "${start%/}"/* ]]; then
    echo "Error: refusing to start in $STARTDIR: it would make all of $HOME writable. Start in a project directory." >&2
    exit 1
  fi
  launcher="$(command -v "$tool")" || return 0
  [[ -f "$launcher" ]] || return 0
  grep -qx '# Managed by aicoding immutable runtime\.' "$launcher" || return 0
  current="$(sed -n 's/^current=//p' "$launcher" | head -n 1)"
  [[ "$current" == /* ]] || return 0
  data="$(readlink -f "$(dirname "$(dirname "$current")")")" || return 0
  case "$data/" in "$start"/*) ;; *)
    case "$start/" in "$data"/current/*|"$data"/versions/*) ;; *) return 0 ;; esac
  esac
  echo "Error: refusing to start in $STARTDIR: it would make aicoding's installed tools writable. Start in a project directory." >&2
  exit 1
}

# --- pi extension files ---
# pi loads `--extension PATH` / `-e PATH` from anywhere on the host, so collect
# PATH for a read-only bind. Output is a flat list of (target dest) pairs:
# target is fully resolved, dest is the path pi will open. Package sources and
# missing paths are left for pi to handle. Regular files only: a directory
# mount could cover the project or expose host sockets. Paths in the project
# or ~/.pi are bound already, and a symlink there is deliberately not followed,
# because an earlier session could have planted it.
# Usage: resolve_extension_binds OUT_ARRAY "$@"
resolve_extension_binds() {
  local -n _reb_out=$1
  shift
  local path dest target
  while (( $# )); do
    case "$1" in
      --) return 0 ;;
      --extension|-e) ;;
      *) shift; continue ;;
    esac
    shift
    (( $# )) || return 0
    path=$1
    shift
    case "$path" in
      "~/"*) path="$HOME/${path#"~/"}" ;;
      /*) ;;
      *) path="$STARTDIR/$path" ;;
    esac
    dest="$(realpath -ms -- "$path")"
    [[ -e "$dest" ]] || continue
    target="$(readlink -f -- "$dest")" || continue
    case "$dest" in
      "$STARTDIR"|"$STARTDIR"/*|"$HOME/.pi"|"$HOME/.pi"/*) continue ;;
    esac
    if [[ ! -f "$target" ]]; then
      echo "[bw] ⚠ skipping extension that is not a regular file: $path" >&2
      continue
    fi
    _reb_out+=("$target" "$dest")
  done
}

# --- Symlink target resolution ---
# Recursively scans scan_root (bounded depth, default 3) for symlinks and
# appends their resolved targets to the named output array, so callers can
# bind them read-only and host-managed config symlinked into a rw-bound tree
# still resolves inside the sandbox. Handles spaces in paths (find -print0).
# Per-target rules (unchanged from the original pi-bw top-level loop):
#   - dangling links are skipped with a warning
#   - targets already under bound_root or $STARTDIR are skipped silently
#     (already mounted; re-binding could shadow a rw bind with ro)
#   - only regular-file targets are followed; /, $HOME, and $HOME's
#     ancestors are rejected with a warning
# Identical targets are deduplicated (sibling symlinks often share a repo).
# Directory symlinks inside scan_root are NOT descended into (plain find,
# not -L): following them could walk arbitrary host trees and defeat the
# depth bound.
# Usage: resolve_symlink_binds OUT_ARRAY scan_root bound_root [max_depth]
resolve_symlink_binds() {
  local -n _rsb_out=$1
  local scan_root="$2"
  local bound_root="$3"
  local max_depth="${4:-3}"
  local -A _rsb_seen=()
  local link target
  [[ -d "$scan_root" ]] || return 0
  while IFS= read -r -d '' link; do
    target="$(readlink -f "$link" || true)"
    if [[ -z "$target" || ! -e "$target" ]]; then
      echo "[bw] ⚠ skipping dangling symlink: $link" >&2
      continue
    fi
    case "$target" in
      "$bound_root"|"$bound_root"/*|"$STARTDIR"|"$STARTDIR"/*) continue ;;
    esac
    if [[ ! -f "$target" || "$target" == "/" || "$target" == "$HOME" || "$HOME" == "$target"/* ]]; then
      echo "[bw] ⚠ skipping symlink target outside allowed scope: $link -> $target" >&2
      continue
    fi
    [[ -n "${_rsb_seen[$target]:-}" ]] && continue
    _rsb_seen["$target"]=1
    _rsb_out+=("$target")
  done < <(find "$scan_root" -mindepth 1 -maxdepth "$max_depth" -type l -print0)
}

# --- Docker allowlist derivation ---
# Scans the project directory for Docker Compose files and Docker-based MCP
# server configs. Produces a JSON allowlist for bw-docker-guard.
# Sets: BW_DOCKER_MODE ("guarded"|"readonly"), BW_DOCKER_GUARD_CONFIG (path)
derive_docker_allowlist() {
  local images=() networks=() buildable_images=() extra_volume_paths=() compose_project=""

  # --- Source 1: Docker Compose files ---
  local compose_file=""
  for f in docker-compose.yml docker-compose.yaml compose.yml compose.yaml; do
    if [[ -f "$STARTDIR/$f" ]]; then
      compose_file="$STARTDIR/$f"
      break
    fi
  done

  if [[ -n "$compose_file" ]]; then
    # Use docker compose config to resolve interpolation, extends, etc.
    local resolved
    if ! command -v docker &>/dev/null; then
      echo "Warning: docker not found; cannot resolve compose file" >&2
    elif ! docker compose version &>/dev/null; then
      echo "Warning: docker compose plugin not available; cannot resolve compose file" >&2
    elif resolved="$(docker compose -f "$compose_file" config --format json 2>/dev/null)"; then
      # Extract project name from resolved config (handles COMPOSE_PROJECT_NAME, name: directive, etc.)
      compose_project="$(echo "$resolved" | jq -r '.name // empty' 2>/dev/null)"
      [[ -z "$compose_project" ]] && compose_project="$(basename "$STARTDIR")"

      # Extract service images (explicit image or default name for build-only services)
      local compose_images
      compose_images="$(echo "$resolved" | jq -r --arg proj "$compose_project" '
        .services // {} | to_entries[] |
        if .value.image then .value.image
        elif .value.build then "\($proj)-\(.key)"
        else empty end
      ' 2>/dev/null)"
      while IFS= read -r img; do
        [[ -n "$img" ]] && images+=("$img")
      done <<< "$compose_images" || true

      # Extract the tags a BUILD is allowed to produce: only services that
      # actually declare build:. This is a strict subset of allowed_images,
      # and it is what POST /build is checked against.
      #
      # Why a separate list (BWAICODE-2): allowed_images matches by NAME, so
      # a build tagged exactly "postgres:16" passed the image check, and
      # Docker resolves that name from the local cache ahead of a registry
      # pull, so the build shadows the real image for every later create.
      # Only
      # services with a build: section have any business minting a tag, so
      # nothing else may.
      local compose_buildable
      compose_buildable="$(echo "$resolved" | jq -r --arg proj "$compose_project" '
        .services // {} | to_entries[] |
        select(.value.build) |
        .value.image // "\($proj)-\(.key)"
      ' 2>/dev/null)"
      while IFS= read -r img; do
        [[ -n "$img" ]] && buildable_images+=("$img")
      done <<< "$compose_buildable" || true

      # Extract resolved network names (uses .name field which includes project prefix)
      local compose_networks
      compose_networks="$(echo "$resolved" | jq -r '.networks // {} | to_entries[] | .value.name // .key' 2>/dev/null)"
      while IFS= read -r net; do
        [[ -n "$net" ]] && networks+=("$net")
      done <<< "$compose_networks" || true

      # Bind mount sources are deliberately NOT harvested from the compose
      # file. The project is untrusted input, so letting it nominate entries
      # in allowed_volume_paths meant a repository could request "/" or a
      # Docker socket and have the guard honour it (CAF-001). Operators who
      # genuinely need an out-of-project mount set BW_EXTRA_VOLUME_PATHS
      # host-side; see docs/docker-security.md.
    else
      echo "Warning: docker compose config failed for $compose_file; allowlist may be incomplete" >&2
      compose_project="$(basename "$STARTDIR")"
    fi
  fi

  # --- Source 2: MCP server configs (Docker-based entries) ---
  # Extracts image names from MCP entries with "command": "docker"
  #
  # Best-effort: this parser handles common docker run flag patterns but cannot
  # cover every possible flag combination. Unknown flags with values may cause
  # the image to be missed; the user can add images to the allowlist manually.
  _extract_mcp_docker_images() {
    local file="$1"
    [[ -f "$file" ]] || return 0
    # Find entries where command is "docker", extract the image from args.
    # The image is the first arg that isn't a flag (doesn't start with -)
    # and isn't a flag value (not preceded by a flag that takes a value).
    local mcp_images
    mcp_images="$(jq -r '
      (.mcpServers // {}) | to_entries[] |
      select(.value.command == "docker") |
      .value.args // [] |
      # Walk args: skip "run" and flags, find the image
      reduce .[] as $arg (
        {state: "scanning", image: null};
        if .image != null then .
        elif .state == "skip_next" then .state = "scanning"
        elif $arg == "run" then .state = "scanning"
        elif ($arg | test("^--?[a-zA-Z]")) then
          # Flags that take a value: skip the next arg
          if ($arg | test("^--(network|name|env|volume|workdir|user|entrypoint|label|mount|publish|expose|hostname|domainname|memory|cpus|platform|pull|runtime|security-opt|ulimit|log-driver|log-opt|pid|uts|ipc|cgroupns|restart|stop-signal|stop-timeout|memory-swap|cpu-shares|shm-size|pids-limit|tmpfs|add-host|dns|mac-address|cap-add|cap-drop|device|cidfile)=")) then .
          elif ($arg | test("^-[evpwumlh]$")) then {state: "skip_next", image: null}
          elif ($arg | test("^--(network|name|env|volume|workdir|user|entrypoint|label|mount|publish|expose|hostname|domainname|memory|cpus|platform|pull|runtime|security-opt|ulimit|log-driver|log-opt|pid|uts|ipc|cgroupns|restart|stop-signal|stop-timeout|memory-swap|cpu-shares|shm-size|pids-limit|tmpfs|add-host|dns|mac-address|cap-add|cap-drop|device|cidfile)$")) then {state: "skip_next", image: null}
          else .
          end
        elif ($arg | test("^-")) then .
        else {state: "done", image: $arg}
        end
      ) | .image // empty
    ' "$file" 2>/dev/null)"
    while IFS= read -r img; do
      [[ -n "$img" ]] && images+=("$img")
    done <<< "$mcp_images" || true

    # Also extract images from shell-wrapped docker commands
    # (e.g. "command": "sh", "args": ["-c", "... docker run ... image ..."])
    local shell_mcp_images
    shell_mcp_images="$(jq -r '
      (.mcpServers // {}) | to_entries[] |
      select((.value.command // "") | test("^(sh|bash|/bin/sh|/bin/bash)$")) |
      .value.args // [] |
      (index("-c")) as $idx |
      if $idx then .[$idx + 1] // empty else empty end |
      capture("docker\\s+run\\s+(?<rest>.*)") | .rest |
      [split(" ")[] | select(. != "")] |
      reduce .[] as $arg (
        {state: "scanning", image: null};
        if .image != null then .
        elif .state == "skip_next" then .state = "scanning"
        elif ($arg | test("^--?[a-zA-Z]")) then
          if ($arg | test("^--(network|name|env|volume|workdir|user|entrypoint|label|mount|publish|expose|hostname|domainname|memory|cpus|platform|pull|runtime|security-opt|ulimit|log-driver|log-opt|pid|uts|ipc|cgroupns|restart|stop-signal|stop-timeout|memory-swap|cpu-shares|shm-size|pids-limit|tmpfs|add-host|dns|mac-address|cap-add|cap-drop|device|cidfile)=")) then .
          elif ($arg | test("^-[evpwumlh]$")) then {state: "skip_next", image: null}
          elif ($arg | test("^--(network|name|env|volume|workdir|user|entrypoint|label|mount|publish|expose|hostname|domainname|memory|cpus|platform|pull|runtime|security-opt|ulimit|log-driver|log-opt|pid|uts|ipc|cgroupns|restart|stop-signal|stop-timeout|memory-swap|cpu-shares|shm-size|pids-limit|tmpfs|add-host|dns|mac-address|cap-add|cap-drop|device|cidfile)$")) then {state: "skip_next", image: null}
          else .
          end
        elif ($arg | test("^-")) then .
        else {state: "done", image: $arg}
        end
      ) | .image // empty
    ' "$file" 2>/dev/null)"
    while IFS= read -r img; do
      [[ -n "$img" ]] && images+=("$img")
    done <<< "$shell_mcp_images" || true
  }

  # Check per-project MCP configs
  _extract_mcp_docker_images "$STARTDIR/.mcp.json"
  _extract_mcp_docker_images "$STARTDIR/.claude/settings.local.json"

  # Check global Claude Code config
  _extract_mcp_docker_images "$HOME/.claude.json"

  # Check global Claude desktop config
  _extract_mcp_docker_images "$HOME/.config/Claude/claude_desktop_config.json"

  # --- Source 3: operator-supplied extra volume paths (host-side only) ---
  # Colon-separated, set in the user's own shell, never read from the project.
  if [[ -n "${BW_EXTRA_VOLUME_PATHS:-}" ]]; then
    local IFS=:
    for bp in $BW_EXTRA_VOLUME_PATHS; do
      [[ -n "$bp" ]] && extra_volume_paths+=("$bp")
    done
  fi

  # --- Deduplicate ---
  local unique_images=() unique_networks=()
  local -A seen_img seen_net
  for img in "${images[@]}"; do
    if [[ -z "${seen_img[$img]:-}" ]]; then
      unique_images+=("$img")
      seen_img[$img]=1
    fi
  done
  for net in "${networks[@]}"; do
    if [[ -z "${seen_net[$net]:-}" ]]; then
      unique_networks+=("$net")
      seen_net[$net]=1
    fi
  done

  # --- Determine mode ---
  if (( ${#unique_images[@]} > 0 )); then
    BW_DOCKER_MODE="guarded"
  else
    BW_DOCKER_MODE="readonly"
  fi

  # --- Write JSON config ---
  BW_DOCKER_GUARD_CONFIG="$(mktemp /tmp/bw-docker-guard-XXXXXX.json)"

  local images_json networks_json volume_paths_json
  images_json="$(printf '%s\n' "${unique_images[@]}" | jq -R . | jq -s .)"
  if (( ${#unique_networks[@]} > 0 )); then
    networks_json="$(printf '%s\n' "${unique_networks[@]}" | jq -R . | jq -s .)"
  else
    networks_json="[]"
  fi
  local buildable_json
  if (( ${#buildable_images[@]} > 0 )); then
    buildable_json="$(printf '%s\n' "${buildable_images[@]}" | jq -R . | jq -s 'unique')"
  else
    buildable_json="[]"
  fi
  if (( ${#extra_volume_paths[@]} > 0 )); then
    volume_paths_json="$(printf '%s\n' "${extra_volume_paths[@]}" | jq -R . | jq -s .)"
  else
    volume_paths_json="[]"
  fi

  # --- Host-resolved infrastructure facts ---
  # Both are derived from the local Docker daemon, never from project input.
  # A digest names content, so it cannot be minted; a container ID list is
  # a snapshot of what already exists on this host.
  local infra_digests_json="[]" preowned_json="[]"
  if command -v docker &>/dev/null; then
    local buildkit_digests
    buildkit_digests="$(docker image inspect \
      --format '{{range .RepoDigests}}{{println .}}{{end}}' \
      moby/buildkit 2>/dev/null | sed -n 's/.*@//p' | sort -u || true)"
    if [[ -n "$buildkit_digests" ]]; then
      infra_digests_json="$(printf '%s\n' "$buildkit_digests" | jq -R . | jq -s 'map(select(. != ""))')"
    fi

    # Resolve pre-owned containers by IMAGE, not by name: a name filter would
    # promote any container a caller (or a prior/sibling session) happened to
    # name "buildx_buildkit_*" to infra status. Image IDs are content
    # addresses the caller cannot mint, the same digest-over-name principle
    # as InfraImageDigests above. Seed both the container's full ID and its
    # name so a request addressed either way resolves.
    local buildkit_image_ids preowned=""
    buildkit_image_ids="$(docker images -q moby/buildkit 2>/dev/null | sort -u || true)"
    if [[ -n "$buildkit_image_ids" ]]; then
      while IFS= read -r img_id; do
        [[ -z "$img_id" ]] && continue
        preowned+="$(docker ps -a --no-trunc --filter "ancestor=$img_id" --format '{{.ID}}' 2>/dev/null)"$'\n'
        preowned+="$(docker ps -a --filter "ancestor=$img_id" --format '{{.Names}}' 2>/dev/null)"$'\n'
      done <<<"$buildkit_image_ids"
    fi
    preowned="$(printf '%s' "$preowned" | sort -u)"
    if [[ -n "$preowned" ]]; then
      preowned_json="$(printf '%s\n' "$preowned" | jq -R . | jq -s 'map(select(. != ""))')"
    fi
  fi

  jq -n \
    --arg project_dir "$STARTDIR" \
    --arg compose_project "$compose_project" \
    --argjson images "$images_json" \
    --argjson networks "$networks_json" \
    --argjson buildable "$buildable_json" \
    --arg volume_mount_root "$STARTDIR" \
    --argjson volume_paths "$volume_paths_json" \
    --argjson infra_digests "$infra_digests_json" \
    --argjson preowned "$preowned_json" \
    '{
      project_dir: $project_dir,
      compose_project: $compose_project,
      allowed_images: $images,
      allowed_networks: $networks,
      buildable_images: $buildable,
      volume_mount_root: $volume_mount_root,
      allowed_volume_paths: $volume_paths,
      infra_image_digests: $infra_digests,
      preowned_containers: $preowned
    }' > "$BW_DOCKER_GUARD_CONFIG"
}

# --- Docker guard lifecycle ---
# Start bw-docker-guard proxy. Sets BW_GUARD_PID, BW_GUARD_SOCKET, BW_DOCKER_HOST.
start_docker_guard() {
  if ! command -v bw-docker-guard &>/dev/null; then
    echo "Error: bw-docker-guard not found in PATH" >&2
    echo "Run: cd $(dirname "$(readlink -f "${BASH_SOURCE[0]}")") && go build -o ~/.local/bin/bw-docker-guard ./cmd/bw-docker-guard" >&2
    exit 1
  fi

  BW_GUARD_SOCKET="/tmp/bw-docker-guard-$$.sock"
  BW_GUARD_LOG="/tmp/bw-docker-guard-$$.log"
  bw-docker-guard \
    --config "$BW_DOCKER_GUARD_CONFIG" \
    --socket "$BW_GUARD_SOCKET" \
    --log "$BW_GUARD_LOG" &
  BW_GUARD_PID=$!

  # Wait for socket to appear (up to 1 second)
  local i
  for i in {1..20}; do
    [[ -S "$BW_GUARD_SOCKET" ]] && break
    sleep 0.05
  done

  if [[ ! -S "$BW_GUARD_SOCKET" ]]; then
    echo "Error: bw-docker-guard failed to start" >&2
    [[ -s "$BW_GUARD_LOG" ]] && tail -5 "$BW_GUARD_LOG" >&2
    kill "$BW_GUARD_PID" 2>/dev/null
    exit 1
  fi

  # Verify the guard process is still alive after socket appeared
  if ! kill -0 "$BW_GUARD_PID" 2>/dev/null; then
    echo "Error: bw-docker-guard exited unexpectedly" >&2
    [[ -s "$BW_GUARD_LOG" ]] && tail -5 "$BW_GUARD_LOG" >&2
    rm -f "$BW_GUARD_SOCKET"
    exit 1
  fi

  # Inside the sandbox, the socket is bind-mounted to a fixed path
  BW_DOCKER_HOST="unix:///run/bw-docker-guard.sock"
}

cleanup_docker_guard() {
  [[ -n "${BW_GUARD_PID:-}" ]] && kill "$BW_GUARD_PID" 2>/dev/null
  [[ -n "${BW_GUARD_SOCKET:-}" ]] && rm -f "$BW_GUARD_SOCKET"
  [[ -n "${BW_GUARD_LOG:-}" ]] && rm -f "$BW_GUARD_LOG"
  [[ -n "${BW_DOCKER_GUARD_CONFIG:-}" ]] && rm -f "$BW_DOCKER_GUARD_CONFIG"
}

# --- Docker overlay bind helper ---
# Adds the appropriate Docker socket bind to the OVERLAY_BINDS array.
# Call after parse_bw_flags, passing the OVERLAY_BINDS array name.
add_docker_overlay_bind() {
  local -n _overlay=$1
  if [[ "$BW_FULL_DOCKER" == true ]]; then
    # --full-docker: mount raw Docker socket (unrestricted access)
    _overlay+=("rw /run/docker.sock")
  elif [[ -n "${BW_GUARD_SOCKET:-}" ]]; then
    # Guarded/read-only: bind-mount the guard proxy socket into the sandbox
    _overlay+=("ro $BW_GUARD_SOCKET /run/bw-docker-guard.sock")
  fi
}

# --- Sensitive file deny list ---
# Default basename patterns (glob syntax) to block AI tools from reading/writing.
# Per-project overrides via .bw-deny-files in the project root.
BW_DENY_FILE_DEFAULTS=(
  # Environment files
  ".env"
  ".env.local"
  ".env.*.local"
  ".env.production"
  ".env.development"
  ".env.staging"
  ".env.secret"
  ".envrc"

  # Private keys
  "id_rsa"
  "id_ed25519"
  "id_ecdsa"
  "id_dsa"
  "*.pem"
  "*.key"
  "*.p12"
  "*.pfx"

  # Credentials & secrets
  "credentials.json"
  "service-account*.json"
  ".secrets.json"
  "secrets.json"

  # Auth configs
  ".netrc"
  ".pypirc"
  ".htpasswd"
  ".pgpass"

  # Cloud / infra
  "terraform.tfvars"
  "*.tfvars"
)

# Load deny patterns: merge defaults with per-project .bw-deny-files overrides.
# Writes resolved patterns to a temp file and sets BW_DENY_PATTERNS_FILE.
load_deny_patterns() {
  local -A patterns=()

  # Start with defaults
  for p in "${BW_DENY_FILE_DEFAULTS[@]}"; do
    patterns["$p"]=1
  done

  # Apply per-project overrides
  local override_file="$STARTDIR/.bw-deny-files"
  if [[ -f "$override_file" ]]; then
    local first_line=true
    while IFS= read -r line || [[ -n "$line" ]]; do
      # Strip inline comments and trailing whitespace
      line="${line%%#*}"
      line="${line%"${line##*[![:space:]]}"}"
      [[ -z "$line" ]] && continue

      # !reset clears defaults (must be first non-empty line)
      if [[ "$first_line" == true && "$line" == "!reset" ]]; then
        patterns=()
        first_line=false
        continue
      fi
      first_line=false

      case "$line" in
        -\ *|-[[:space:]]*)
          # Remove pattern
          local pat="${line#-}"
          pat="${pat#"${pat%%[![:space:]]*}"}"
          unset "patterns[$pat]"
          ;;
        +\ *|+[[:space:]]*)
          # Add pattern
          local pat="${line#+}"
          pat="${pat#"${pat%%[![:space:]]*}"}"
          patterns["$pat"]=1
          ;;
        *)
          # Bare line = add
          patterns["$line"]=1
          ;;
      esac
    done < "$override_file"
  fi

  # Write to temp file
  BW_DENY_PATTERNS_FILE="$(mktemp /tmp/bw-deny-patterns-XXXXXX.txt)"
  for p in "${!patterns[@]}"; do
    echo "$p"
  done > "$BW_DENY_PATTERNS_FILE"
}

# --- MCP env var loader ---
# Scans MCP config files for env var references, checks the environment, and
# loads missing vars from .env. Sets BW_MCP_ENV_ARGS with --setenv flags.
#
# Supported config formats:
#   - .mcp.json (Claude Code): ${VAR_NAME} / ${VAR_NAME:-default} in string values
#   - opencode.json (OpenCode): {env:VAR_NAME} in string values, plus keys in
#     mcp.*.environment objects
load_mcp_env_vars() {
  BW_MCP_ENV_ARGS=()

  # Collect env var names from all MCP config files
  local needed_vars=""

  # --- Claude Code: .mcp.json ---
  local mcp_file="$STARTDIR/.mcp.json"
  if [[ -f "$mcp_file" ]]; then
    local claude_vars
    claude_vars="$(jq -r '.. | strings' "$mcp_file" 2>/dev/null \
      | grep -oP '\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-[^}]*)?\}' \
      | sed 's/\${//;s/:-.*//;s/}//' \
      | sort -u)" || true
    [[ -n "$claude_vars" ]] && needed_vars+=$'\n'"$claude_vars"
  fi

  # --- OpenCode: opencode.json / opencode.jsonc (project + global) ---
  local oc_file
  for oc_file in \
    "$STARTDIR/opencode.json" \
    "$STARTDIR/.opencode/opencode.json" \
    "$HOME/.config/opencode/opencode.json" \
    "$HOME/.config/opencode/opencode.jsonc" \
    "$HOME/.config/opencode/config.json"; do
    [[ -f "$oc_file" ]] || continue
    local oc_vars
    # {env:VAR_NAME} references anywhere in string values — OpenCode resolves
    # these from process.env at config load time, so they must be in bwrap env.
    oc_vars="$(jq -r '.. | strings' "$oc_file" 2>/dev/null \
      | grep -oP '\{env:([A-Za-z_][A-Za-z0-9_]*)\}' \
      | sed 's/{env://;s/}//' \
      | sort -u)" || true
    [[ -n "$oc_vars" ]] && needed_vars+=$'\n'"$oc_vars"
    # {env:VAR} references inside mcp.*.environment VALUES — the key names
    # themselves don't matter (OpenCode passes them to the MCP server directly).
    local env_val_refs
    env_val_refs="$(jq -r '.mcp // {} | to_entries[] | .value.environment // {} | to_entries[] | .value' "$oc_file" 2>/dev/null \
      | grep -oP '\{env:([A-Za-z_][A-Za-z0-9_]*)\}' \
      | sed 's/{env://;s/}//' \
      | sort -u)" || true
    [[ -n "$env_val_refs" ]] && needed_vars+=$'\n'"$env_val_refs"
  done

  # Deduplicate
  needed_vars="$(echo "$needed_vars" | grep -v '^$' | sort -u)" || true
  [[ -z "$needed_vars" ]] && return 0

  # Parse .env file into an associative array (only if it exists)
  local -A env_file_vars=()
  local env_file="$STARTDIR/.env"
  if [[ -f "$env_file" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      # Skip blank lines and comments
      [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
      # Strip leading "export "
      line="${line#export }"
      # Split on first =
      local key="${line%%=*}"
      local val="${line#*=}"
      # Validate key
      [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
      # Strip surrounding quotes from value
      if [[ "$val" =~ ^\"(.*)\"$ ]]; then
        val="${BASH_REMATCH[1]}"
      elif [[ "$val" =~ ^\'(.*)\'$ ]]; then
        val="${BASH_REMATCH[1]}"
      fi
      env_file_vars["$key"]="$val"
    done < "$env_file"
  fi

  # Resolve each needed var
  local var
  while IFS= read -r var; do
    [[ -z "$var" ]] && continue
    if [[ -n "${!var:-}" ]]; then
      # Already in environment — pass it through
      BW_MCP_ENV_ARGS+=(--setenv "$var" "${!var}")
    elif [[ -n "${env_file_vars[$var]+set}" ]]; then
      # Found in .env
      BW_MCP_ENV_ARGS+=(--setenv "$var" "${env_file_vars[$var]}")
      echo "[bw] MCP env: loaded $var from .env" >&2
    else
      echo "[bw] ⚠ MCP env: $var not found (not in environment or .env)" >&2
    fi
  done <<< "$needed_vars"
}

# Extended cleanup: docker guard + deny patterns temp file
cleanup_bw() {
  cleanup_docker_guard
  [[ -n "${BW_DENY_PATTERNS_FILE:-}" ]] && rm -f "$BW_DENY_PATTERNS_FILE"
}

# Parse bw-AICode flags from arguments.
# Sets: BW_FULL_DOCKER (bool), BW_DOCKER_HOST (env value), BW_TOOL_ARGS (passthrough),
#       BW_DOCKER_MODE ("guarded"|"readonly"|"full"), BW_GUARD_PID, BW_GUARD_SOCKET,
#       BW_NO_DENY_FILES (bool)
parse_bw_flags() {
  BW_FULL_DOCKER=false
  BW_NO_DENY_FILES=false
  BW_TOOL_ARGS=()
  for arg in "$@"; do
    case "$arg" in
      --full-docker) BW_FULL_DOCKER=true ;;
      --no-deny-files) BW_NO_DENY_FILES=true ;;
      *) BW_TOOL_ARGS+=("$arg") ;;
    esac
  done

  # WSL2: Docker Desktop symlinks binaries and CLI plugins from /usr into
  # /mnt/wsl/docker-desktop/cli-tools/... which isn't mounted by default.
  # Bind-mount the entire cli-tools tree so docker, docker compose, buildx,
  # and all other plugins work inside the sandbox — needed in both guarded
  # and full-docker modes, since the guard only controls the socket, not the CLI.
  local wsl_cli_tools="/mnt/wsl/docker-desktop/cli-tools"
  if [[ -d "$wsl_cli_tools" ]]; then
    COMMON_BINDS+=("ro $wsl_cli_tools")
  fi

  if [[ "$BW_FULL_DOCKER" == true ]]; then
    BW_DOCKER_HOST="unix:///var/run/docker.sock"
    BW_DOCKER_MODE="full"
    echo "[bw] Docker: full (unrestricted socket access)" >&2
  else
    # Derive allowlist from project config and start the guard proxy
    derive_docker_allowlist
    start_docker_guard
    _print_guard_summary
  fi
}

# Print a startup summary of the Docker guard configuration.
_print_guard_summary() {
  local cfg="$BW_DOCKER_GUARD_CONFIG"
  local mode="$BW_DOCKER_MODE"
  local images networks buildable

  if [[ "$mode" == "readonly" ]]; then
    echo "[bw] Docker: read-only (no images allowed)" >&2
    echo "[bw]   log: $BW_GUARD_LOG" >&2
    return
  fi

  images="$(jq -r '.allowed_images[]' "$cfg" 2>/dev/null)"
  networks="$(jq -r '.allowed_networks[]' "$cfg" 2>/dev/null)"
  buildable="$(jq -r '.buildable_images[]' "$cfg" 2>/dev/null)"

  echo "[bw] Docker: guarded" >&2
  echo "[bw]   log: $BW_GUARD_LOG" >&2
  if [[ -n "$images" ]]; then
    echo "[bw]   images:" >&2
    while IFS= read -r img; do
      echo "[bw]     + $img" >&2
    done <<< "$images"
  fi
  if [[ -n "$buildable" ]]; then
    echo "[bw]   buildable (docker build -t):" >&2
    while IFS= read -r img; do
      echo "[bw]     + $img" >&2
    done <<< "$buildable"
  fi
  if [[ -n "$networks" ]]; then
    echo "[bw]   networks:" >&2
    while IFS= read -r net; do
      echo "[bw]     + $net" >&2
    done <<< "$networks"
  fi
}
