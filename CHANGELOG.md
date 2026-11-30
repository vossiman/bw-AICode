# Changelog

## Unreleased

### Fix: pi-bw works as the pi binary in T3 Code

- **A bare `--version` or `-v` runs in a minimal sandbox** (whole filesystem
  read-only, no network), so a health check from `$HOME` succeeds.
- **The wrappers refuse to start in `$HOME`, above it, or in the aicoding
  data dir.** The start directory is writable, so that exposed the home
  directory or the installed tools. On aicoding-managed hosts most of these
  already failed with `Can't make symlink`.
- **`pi-bw` adds a read-only bind for an `--extension` / `-e` file that is not
  mounted already.** pi exited with `Extension path does not exist` for those.
  Extension directories outside the project are still not mounted.

### Fix: wrappers start on aicoding-managed hosts

- **A host without `moby/buildkit` no longer kills every wrapper.** The
  buildkit probes in `derive_docker_allowlist` ran inside pipelines under
  `set -euo pipefail`, so a missing image (or a stopped daemon) made the
  wrapper exit silently before the sandbox started.
- **`claude-bw`, `opencode-bw` and `pi-bw` now follow aicoding launchers.**
  aicoding installs `~/.local/bin/<tool>` as a launcher into
  `~/.local/share/aicoding/current/<tool>`, which the sandbox never mounted, so
  the launcher exited 1. `add_managed_tool_binds` reads the launcher's
  `current=` path (so a nondefault aicoding data dir works), binds only the
  active release read-only, and gives the sandbox its own `current` symlink
  pinned to it. A pointer outside `versions/<tool>` is refused.
- **`pi-bw` mounts the host's node and puts it ahead of the system paths**
  (after the project venv and pi's own directory), so pi does not fall back
  to an older `/usr/bin/node`. It runs the `pi` it resolved on the host, so
  an npm-installed copy next to node cannot shadow the managed one.

### Security: the four residuals left open by the CAF-001 rewrite

The rewrite below closed the escape chain and left four findings filed rather
than fixed (BWAICODE-2 through -5). All four are now closed. Behaviour changes
an operator will notice:

- **`docker build -t <tag>` now requires `<tag>` to be a compose service with
  a `build:` section**, not merely an allowlisted image. The two lists are now
  separate (`buildable_images` in the guard config, derived host-side). The
  general image allowlist matches by NAME so an untagged pull resolves, which
  meant a build tagged exactly `postgres:16` was allowed and then shadowed the
  registry image in the local cache for every later create (BWAICODE-2).
- **The build query string is deny-by-default**, like the container-create
  body. `?remote=URL` is denied outright, `?networkmode=` is held to the same
  rule as container create (`docker build --network host` was allowed even
  though `docker run --network host` was not), and a parameter the guard has
  not reasoned about is denied (BWAICODE-5). The parameters a real
  `docker build` sends are covered, verified against docker 29.7.2.
- **The exec create body is deny-by-default too.** It used to be read only for
  `Privileged`, with every other field forwarded unread (BWAICODE-5).
- **A `Binds` entry naming a volume is now resolved against the daemon.** A
  volume that does not exist is fine; one carrying a `device` driver option is
  checked against the same path rules a host bind gets; one on a third-party
  driver is denied. A volume created with `device=/,o=bind` was a host-root
  mount that the name alone could not reveal (BWAICODE-4).
- **A `volume_mount_root` or `BW_EXTRA_VOLUME_PATHS` entry that contains a
  Docker socket is now refused at config load**, with an error naming the
  socket. `/var` and `/` used to be denied only because they lost the
  allowlist comparison later, so the guarantee depended on the allowlist being
  sane rather than on the socket rule (BWAICODE-3).

### Security: CAF-001 guard rewrite

An audit (CAF-001) found a three-step host escape built entirely from
caller-chosen names: an image name claiming to be infrastructure, a
compose-harvested bind path, and a `buildx_buildkit_`-prefixed container
name. The guard now grants privilege only from facts the host resolves,
never facts the caller supplies. Behaviour changes an operator will notice:

- **Untagged `docker build` is now denied**, and every `-t` tag on a build
  must be in the allowlist. Previously all builds were allowed
  unconditionally.
- **`docker load` / `POST /images/load` is now denied in every mode**
  (including guarded mode). A loaded tar's own repo-tags can't be checked
  without unpacking the stream, so it was an unconstrained way to mint an
  image name. Use `--full-docker` if you need it.
- Infrastructure images (buildkit, etc.) are now matched by content
  **digest**, resolved host-side at session start, not by name — and a
  digest match relaxes only `Privileged`, not the rest of `HostConfig`.
- Bind mount paths outside the project directory are no longer harvested
  from the project's own `docker-compose.yml`; they come only from the
  operator's `BW_EXTRA_VOLUME_PATHS` environment variable.
- Container ownership for pre-existing infrastructure containers is seeded
  from a host-side `docker ps` snapshot, not recognised by a
  `buildx_buildkit_` name prefix a caller could reproduce.
- Mount `Type` is now default-deny (only a validated `bind` and a harmless
  `tmpfs` pass); reads are now deny-by-default with ownership enforced on
  per-container reads (`logs`, `stats`, `archive`, `changes`, `top`,
  `export`), matching the write path.
- **Container create now fails closed on unknown fields.** A create body may
  only contain fields the guard has explicitly reasoned about; anything else
  is denied. The old model enumerated the dangerous `HostConfig` fields and
  denied those, so every field it had not heard of was permitted — which is
  how the same host escape was found six times. Operator-visible effect:
  **`--sysctl`, `--runtime`, `--storage-opt` and `--annotation` are now
  denied in guarded mode** (compose `sysctls:` is the common one), along with
  `--cidfile`, `--cgroup-parent`, `--volume-driver`, `--link` and the
  address-taking log drivers; and a field added by a future Docker API
  version is denied until someone reasons about it. If a project needs one,
  add it to `hostConfigKnownKeys` with the reasoning in a reviewed change.
- **`--security-opt systempaths=unconfined` is now denied.** The CLI turns
  it into empty `MaskedPaths`/`ReadonlyPaths` arrays plus an empty
  `SecurityOpt`, so the `SecurityOpt` check never saw it; an empty array
  replaces the daemon's `/proc` defaults, making host-global
  `/proc/sys/kernel/core_pattern` writable and unmasking `/proc/kcore`.
- **`--device-cgroup-rule` and `--gpus` are now denied.** `--device` was
  already denied, but `CAP_MKNOD` is in Docker's default capability set, so
  the device cgroup was the only barrier left between a container and the
  host's raw block devices.
- **Privileged containers are now denied outright, for every image.** A
  pinned infra digest no longer relaxes `Privileged`; it now buys only the
  right to name the image without allowlisting it. The digest pins the
  image's CONTENT while the COMMAND stays caller-supplied — through
  `Entrypoint`, `Cmd`, and also `Healthcheck`, which the daemon executes and
  whose output comes back through `docker inspect` — so the relaxation
  amounted to a root shell in a privileged container behind a digest that
  `GET /images/json` hands out for free. Nothing needed it: `bw-common.sh`
  seeds buildkit builders that already exist host-side, so the guard only
  has to operate a privileged builder, never create one.
- **`exec` and `attach` on host-seeded containers are denied in every
  mode.** Seeding exists so a session can manage buildkit's lifecycle; that
  container runs privileged, so a shell inside it was a host escape needing
  no create call at all. Lifecycle actions (start/stop/wait) and inspect
  still work.
- **Consequence, stated plainly: the buildx `docker-container` driver no
  longer works through the guard for BUILDS.** It builds by exec'ing into
  the builder container (a real build traces four `exec` calls). The
  casualties are multi-platform builds (`--platform linux/amd64,linux/arm64`)
  and cache export/import (`--cache-to` / `--cache-from`). Plain
  `docker build` and `docker compose build` use the default `docker` driver
  and `POST /build`, and are unaffected. Use `--full-docker`, or build
  outside the sandbox, when you need the container driver.

See `docs/docker-security.md` for the full accounting, including the
residuals that remain open (named-volume binds, host-wide volume-name
visibility, `/events` verbosity, name-based image allowlisting, socket
denial not covering ancestor directories, and validate-time-vs-daemon-time
TOCTOU on symlinks).

## v1.0.0

First stable release of bw-AICode — bubblewrap sandbox wrappers with Docker API guard proxy.

### Sandbox features
- Read-only system mounts (`/usr`, `/lib`, `/bin`, `/etc`)
- Current directory as the only writable project area
- Isolated IPC/PID namespaces (user namespace preserved for docker group)
- Tmux socket isolation from host sessions
- Auto-detected local `.venv` activation
- WSL2 Docker Desktop CLI tools support

### Docker guard proxy (`bw-docker-guard`)
- Deny-by-default Docker API filtering via Unix socket proxy
- Three modes: **read-only** (no compose/MCPs found), **guarded** (allowlist derived), **full** (`--full-docker` flag)
- Automatic allowlist derivation from Docker Compose files and MCP server configs
- Container ownership tracking — only session-created containers can be managed
- Seed existing compose project containers (all states) on startup

### Guarded mode security policy
- Image allowlist enforced on container create and image pull
- Network allowlist enforced on network create (names resolved from compose config)
- Volume mounts restricted to project directory + explicitly allowed paths from compose bind mounts
- Docker/Podman socket mounts blocked unless explicitly allowed
- Symlink traversal detection on volume paths
- All builds allowed (security enforced at container-create time)
- Blocked: privileged mode, host namespaces (PID/network/user/IPC/cgroup/UTS), capabilities, devices, VolumesFrom, SecurityOpt
- Relative bind paths resolved against project directory
- Named volumes (Docker-managed) passed through

### Wrapper scripts
- `claude-bw` — Claude Code with `--dangerously-skip-permissions` (safe under bwrap)
- `opencode-bw` — OpenCode with `OPENCODE_PERMISSION=allow`
- `install.sh` — builds binary and symlinks wrappers to `~/.local/bin`
