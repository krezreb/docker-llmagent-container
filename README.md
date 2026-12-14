# docker-llmagent-container

Run the [Codex](https://github.com/openai/codex) and [Claude Code](https://github.com/anthropics/claude-code)
CLI agents inside a locked-down Docker container, with only one project directory
exposed to them.

The point is blast radius. An agent running on the host can read your SSH keys,
your browser profile and every repository you own. Here it sees one directory
and nothing else.

![dev-agent installed, Claude Code running in the sandbox, and the read-only mount refusing writes](docs/demo.gif)

## Why not just the agent's own permissions?

Both agents ship a permission system, and a project `.claude/settings.json` can
deny reads of the obvious secrets:

```json
{
  "permissions": {
    "deny": ["Read(~/.aws/**)", "Read(~/.ssh/**)", "Read(~/.gnupg/**)"]
  }
}
```

Worth having, but those patterns restrict a *tool*, not a *file*. The model can simply
bypass by invoking a shell command and running `cat ~/.aws/credentials`

The `sandbox` block is a real kernel boundary, but it is
opt-out per command, `--dangerously-skip-permissions` can bypass it,
and the rules live in a file inside the one directory the agent may write 🧌.

This container removes the ability for the LLM to access files you don't want it to.
Only the files you choose are in the container's filesystem, and nothing inside can change them.

These two security measures are complements. The container decides what exists; the agent's settings
decide what it may do with what exists. Keep both.

## What you get

- **Ubuntu 26.04 LTS image** with both agents preinstalled globally via npm, plus the
  tooling they expect (git, curl, jq, ripgrep, python3, build-essential, bubblewrap).
- **`dev-agent` wrapper script** that starts a container with a hardened set of
  Docker flags and bind-mounts exactly one project directory, at the very path
  it has on the host, so the paths an agent reports mean the same on both sides.
- **One persistent home** at `~/.local/share/dev-agent/home`, shared by every
  command, so login state and toolchain caches survive between runs and are the
  same whichever command you start.
- **A config file** for any extra host paths you want the agent to see.

## Prerequisites

Docker Engine or Podman, `make` and `git`. Rootless Docker works too.

Make it git 2.48 or newer if you expect an agent to create git worktrees; see
[Git worktrees](#git-worktrees) for why.

### Linux

Install Docker Engine from Docker's own repository, not the distribution package —
the distro version is usually old:

```sh
curl -fsSL https://get.docker.com | sh
```

Then add yourself to the `docker` group so `dev-agent` can talk to the daemon without
`sudo`, and start a new login session for it to take effect:

```sh
sudo usermod -aG docker "$USER"
newgrp docker
docker run --rm hello-world
```

Membership of the `docker` group is equivalent to root on the host. If that is not
acceptable, use [rootless mode](https://docs.docker.com/engine/security/rootless/)
instead; `dev-agent` needs no changes for it.

### Podman

Podman 4.7 or newer works in place of docker, rootful or rootless. `dev-agent`
and the Makefiles use docker when it is installed and podman otherwise; to
choose, set `engine: podman` in `config.yml` (or `DEV_AGENT_ENGINE=podman`) and
pass `ENGINE=podman` to `make`. `--proxy` needs `podman compose`, so install
[podman-compose](https://github.com/containers/podman-compose) too.

Under rootless podman, `dev-agent` exports `PODMAN_USERNS=keep-id`, so your uid
is the same inside the container and out and the bind mounts stay writable.
The docker-compose provider talks to podman's API socket, which ignores that
variable, and leaves the proxy unable to write its state: use podman-compose.

`--dind` works under rootless podman, and its privileged sidecar holds no more
than your own user does, so the warning about root does not apply. Files that
containers started inside it write into the project are owned by one of your
subordinate uids (100000, typically) rather than by you; `podman unshare chown`
takes them back.

Rootless podman reaches the network through pasta by default. If containers
have no route out (`Network unreachable`), as on hosts without IPv6, switch to
slirp4netns in `~/.config/containers/containers.conf`:

```ini
[network]
default_rootless_network_cmd = "slirp4netns"
```

### WSL2

Two options, both fine:

- **Docker Desktop for Windows** with WSL integration enabled for your distribution
  (Settings → Resources → WSL integration). `docker` then works from inside WSL.
- **Docker Engine installed directly in the WSL distribution**, using the Linux steps
  above. With systemd enabled in `/etc/wsl.conf` the daemon starts on its own;
  otherwise start it with `sudo service docker start`.

  ```ini
  # /etc/wsl.conf
  [boot]
  systemd=true
  ```

Keep your projects on the Linux filesystem, under `/home/you/...`, not on `/mnt/c`.
Bind mounts from `/mnt/c` are slow and lose Unix ownership and permissions, which
breaks the `--user` mapping the sandbox relies on.

WSL1 is not supported; check with `wsl -l -v` on the Windows side and convert with
`wsl --set-version <distro> 2`.

## Install

```sh
make install
```

This builds the image (`dev-agent:ubuntu26`), installs the wrapper to
`~/.local/bin/dev-agent`, and writes a starter `~/.config/dev-agent/config.yml`
if you don't already have one. Make sure `~/.local/bin` is on your `PATH`.

To build the image alone:

```sh
make build-image
```

## Keeping the agents current

Both agents are installed from npm, and that layer would otherwise stay cached
until something beneath it changed — a rebuild a year from now could still
hand you the pair that was current on the day you first built. `make
build-image` asks the registry what `latest` means today and passes the two
versions in as build arguments, so the layer is rebuilt when, and only when,
one of them publishes. Everything below it stays cached, which makes the
refresh one `npm install` rather than a whole distribution:

```sh
make build-image      # today's claude-code and codex
make install          # the same, plus the wrapper
```

Name a version to pin one instead:

```sh
make build-image CLAUDE_CODE_VERSION=2.1.267 CODEX_VERSION=0.154.0
```

And to distrust the cache from the base image down — a new apt package, a
rebuilt `ubuntu:26.04` — there is the blunt instrument:

```sh
make build-image DOCKER_BUILD_FLAGS=--no-cache
```

If the registry cannot be reached, both versions fall back to `latest`, which
leaves docker's cache in charge and lets an offline build go through.

## Usage

```
dev-agent [--ro] [--workspace] [--host-network] [--network NAME] [--proxy] [--dind] [--gpu] [--outbox] [--skills-rw] [codex|claude|bash|tmux] [directory] [agent arguments...]
```

`bash` drops you into a shell in the same sandbox, which is useful for
inspecting the image or running a command in the container by hand. `tmux` does
the same inside a tmux session, so you can run an agent and a shell side by side
in one container. Every command shares the same `/home/agent`, so a login done
under `claude` is already there under `bash` or `tmux`.

Both leading arguments are optional: the command defaults to `bash` and the
directory to the current one, so a bare `dev-agent` is the same as
`dev-agent bash .`. Any remaining arguments are passed straight through to the
agent.

```sh
dev-agent
dev-agent codex .
dev-agent claude .
dev-agent codex ~/src/foo
dev-agent claude ~/src/foo --model opus
dev-agent bash ~/src/foo
dev-agent tmux ~/src/foo
dev-agent --ro claude ~/src/foo
dev-agent --workspace claude ~/src/foo
dev-agent --host-network codex ~/src/foo
```

`--ro` mounts the project read-only, for when you want an agent to read the
code and not touch it — investigating a bug, reviewing a branch, answering
questions about an unfamiliar tree. The agent can still write to `/home/agent`
and `/tmp`, so it keeps its own session state, but every write into the project
fails, including `git` ones: no commits, no branch switches, no stray files.

`--host-network` puts the container in the host's network namespace
(`docker run --network host`), so a service it starts is reachable on your own
`localhost`. Codex's login flow needs this: it sends you to a callback URL on
localhost, which otherwise lands in your browser outside the container and
reaches nothing. It costs the container's network isolation — it shares your
network interfaces and can talk to anything listening on localhost, including
services bound only there — so use it for the login and drop it afterwards.
Docker also refuses `--hostname` in that mode, so the prompt shows the host's
hostname rather than the image's.

`--network NAME` runs the container on an existing docker network
(`docker run --network NAME`) instead of the default bridge, so it can reach
the other containers on that network by name, such as a database from a compose
project. It also makes the agent reachable from those containers. It cannot be
combined with `--host-network`, `--proxy` or `--dind`. To reach services from
behind the proxy, use `proxy_docker_network` instead.

Options may be given before the command or before the directory, so both
`dev-agent --ro claude ~/src/foo` and `dev-agent claude --ro ~/src/foo` work.
Everything from the directory onwards still goes to the agent untouched.

First run of each agent will prompt you to log in. The credentials are written
to that agent's persistent home on the host, so you only do this once.

## Where the project lives

The project is mounted at the path it already has on this host, and the agent
starts there. A checkout at `~/src/foo` is `/home/you/src/foo` on both sides,
so every path an agent prints — a file it changed, a frame in a stack trace, a
command it suggests you run — is a path that also exists out here, ready to
paste into your own shell. It is still exactly one mount with the same
guarantees; only its destination follows the host.

Two consequences are worth knowing. The container learns the layout of your
home directory — it still cannot reach anything outside the mount, but the name
of the path crosses over. And both agents key their per-project state — session
history, todos — by working directory, so each project now keeps its own
instead of every project sharing one `/workspace` key.

`--workspace` mounts at `/workspace` instead, the way this wrapper behaved
before, and `DEV_AGENT_MIRROR=0` in your shell profile makes that the default
again; `--mirror` then brings a single run back to the host path.

A handful of paths cannot be mirrored: anything inside the container's own
`/home/agent`, and the image's top-level directories such as `/etc` or `/tmp`,
which the project would hide. Those fall back to `/workspace` with a note on
stderr, unless you asked for `--mirror` by name, which turns the fallback into
an error.

## Sandbox details

Every container is started with:

| Flag | Effect |
| --- | --- |
| `--read-only` | Root filesystem is immutable. |
| `--cap-drop=ALL` | No Linux capabilities. |
| `--security-opt=no-new-privileges:true` | No privilege escalation through setuid binaries. |
| `--pids-limit=2048` | Basic fork-bomb protection. |
| `--user $(id -u):$(id -g)` | Files created in the project keep your ownership, not root's. |
| `--tmpfs /tmp`, `--tmpfs /run` | Writable scratch space (`nosuid,nodev`), discarded on exit. |
| `--rm` | Container is destroyed when the agent exits. |
| `--hostname` | Omitted under `--host-network`; otherwise taken from the image, so the shell prompt names the variant: `dev-agent:php` gives `agent@dev-agent-php`. Characters a hostname cannot hold, such as the `:` before the tag, become `-`. |

Only two paths are writable and persistent:

- The project directory — bind-mounted at its host path, or at `/workspace`
  under `--workspace`, and mounted `readonly` when `--ro` is given.
- `/home/agent` — `~/.local/share/dev-agent/home` on the host, shared by every
  command.

The environment is not inherited from your shell. Only `HOME` and `TERM` are
passed in, so API keys and other secrets in your host environment stay on the
host.

The wrapper refuses to mount `/`, `/home`, `/root` or your home directory
outright, since mounting any of those would defeat the purpose.

### Codex's own sandbox does not run in here

Codex sandboxes each command it runs with bubblewrap, which needs to create an
unprivileged user namespace. `bubblewrap` is installed in the image, but on
Ubuntu 24.04 and newer the host sets
`kernel.apparmor_restrict_unprivileged_userns=1`, and unless docker's
`docker-default` AppArmor profile carries the matching `userns` rule the call
is denied inside the container:

```
bwrap: No permissions to create new namespace
```

Check your setup with:

```sh
dev-agent bash . -c 'bwrap --unshare-user --unshare-net --ro-bind / / /bin/true && echo userns-ok'
```

Where it fails, run codex with its own sandbox off — `codex --sandbox
danger-full-access` — and let the container be the sandbox. That is the layer
that matters: codex can then write anywhere it can already reach, which is the
project mount, `/home/agent` and `/tmp`, and nothing else. What you give up is
the inner layer: a command codex runs can rewrite the logins in `/home/agent`
and can reach the network even when codex meant to deny it.

The alternatives loosen the outer layer to enable the inner one, which is a bad
trade here: `--security-opt apparmor=unconfined` drops the container's AppArmor
profile, and `sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` lifts
the restriction for everything on the host, not just this container.

## Docker inside the sandbox (`--dind`)

Some work needs docker itself: a `docker compose up` for integration tests, an
image to build, a database to throw away. `--dind` gives the agent a docker
daemon of its own without handing it the host's:

```sh
dev-agent --dind claude ~/src/foo
```

The daemon runs in a sidecar container, `dev-agent-<command>-<pid>-dind`, and
the agent's container stays exactly as hardened as without the flag. The agent
joins the sidecar's network namespace and reaches the daemon at
`DOCKER_HOST=tcp://127.0.0.1:2375`, which listens on loopback only: the
containers the agent starts cannot reach it, nor can other agents. The sidecar
is removed when the agent exits, and `--kill-all` reaps any left behind.

**This loosens the isolation.** A docker daemon needs privileges the agent's
container does not have. On a plain docker host the sidecar runs
`--privileged`, and an agent that starts a privileged container of its own
through it can mount the host's disks and become root on the host. If the
host has [sysbox](https://github.com/nestybox/sysbox) installed, `dev-agent`
uses its `sysbox-runc` runtime instead, which runs the daemon unprivileged and
closes that path; without it, a warning is printed on every run. Use `--dind`
for agents you would trust with the host's docker group, or install sysbox.

What to expect inside:

- **Bind mounts** work for the project: the sidecar mounts it at the same path,
  so `docker run -v "$PWD":/src` sees it (read-only under `--ro`). Other paths
  — `/tmp`, `/home/agent` — are the sidecar's own and empty.
- **Published ports** land on the agent's `localhost`: after `docker run -p
  8080:80 nginx`, `curl localhost:8080` works from the agent. The host cannot
  reach them.
- **No image cache** survives the session: each run starts with an empty
  `/var/lib/docker`.
- **Under `--proxy`**, the daemon pulls images through the proxy, which shows
  them under the agent's name. The containers it starts have no route out,
  and so no network beyond the proxy, and only if they are pointed at it with
  `HTTP_PROXY` and trust its CA themselves.
- Not with `--host-network`.

The client, compose and buildx are in the base image; `DEV_AGENT_DIND_IMAGE`
names a sidecar image other than `docker:dind`.

## GPUs (`--gpu`)

```sh
dev-agent --gpu claude ~/src/foo
```

`--gpu` looks for the host's GPUs by their device nodes and exposes whatever it
finds, failing if it finds none:

- **NVIDIA** (`/dev/nvidiactl`): passed as `--gpus all`, which needs the
  [NVIDIA Container Toolkit](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/)
  on the host. The toolkit injects the driver libraries and `nvidia-smi`.
- **AMD / ROCm** (`/dev/kfd`): `/dev/kfd` and `/dev/dri` are passed through,
  and the container is added to the groups that own them (usually `video` and
  `render`) by number, since it runs as your uid rather than root.

The CUDA or ROCm userspace is not in the images; PyTorch wheels and the like
bring their own. Under `--dind`, AMD devices are also passed to the sidecar, so
`docker run --device /dev/kfd --device /dev/dri ...` works inside; NVIDIA GPUs
reach the agent but not the containers it starts.

## Getting files out (`--outbox`)

```sh
dev-agent --outbox --ro claude ~/src/foo
```

`--outbox` creates `~/.local/dev-agent-outbox/<container>` on the host and
mounts it at `/outbox`, writable even under `--ro`. The path is printed on stderr at
start. Each container gets its own directory, and it stays after the agent
exits; clean it up yourself.

Do not share a host directory that host tools write into, such as
`/tmp/claude-<uid>`, instead. The agent runs as your uid, so a symlink it plants
there redirects the host's next write to any file you own.

## Git worktrees

Agents like to work in a `git worktree`. The two files that link one back to
its repository hold absolute paths, which only goes wrong when the two sides
disagree about where the checkout is. Mirrored, they agree, and a worktree
made in the container is an ordinary worktree out here.

Under `--workspace` they do not agree. The links then start with `/workspace`
— a location that exists nowhere on the host, so the worktree is not a git
repository at all once you step outside:

```
$ cd .claude/worktrees/readme-fix && git status
fatal: not a git repository: /workspace/.git/worktrees/readme-fix
```

The image therefore sets `worktree.useRelativePaths` in `/etc/gitconfig`, which
makes git write those links relative to the checkout instead. The same two
files then resolve from either side:

```
.claude/worktrees/x/.git    gitdir: ../../../.git/worktrees/x
.git/worktrees/x/gitdir     ../../../.claude/worktrees/x/.git
```

Relative links need **git 2.48 or newer on the host as well**. An older git
reads and writes such a worktree without complaint, but `git worktree list`
reports it as `prunable`, and `git gc` acts on that and drops the
registration. `dev-agent` warns at startup when the host git is too old and
the run is not mirrored; on Ubuntu, `ppa:git-core/ppa` carries a current
build:

```sh
sudo add-apt-repository ppa:git-core/ppa && sudo apt update && sudo apt install git
```

Worktrees left over from an older `/workspace` run keep their absolute paths.
Repair them from the main checkout *inside* the container, where `/workspace`
still means something:

```sh
dev-agent --workspace bash ~/src/foo -c 'git worktree repair'
```

## Extending the image

The image is a base to build on. Put a Dockerfile in `images/`, build it, and point
`DEV_AGENT_IMAGE` at the result:

```dockerfile
# images/rust.Dockerfile
FROM dev-agent:ubuntu26

RUN apt-get update \
    && apt-get install -y --no-install-recommends rustc cargo \
    && rm -rf /var/lib/apt/lists/*
```

```sh
make rust                                          # builds dev-agent:rust
DEV_AGENT_IMAGE=dev-agent:rust dev-agent claude .
dev-agent --image rust claude .                    # same; a bare name means dev-agent:<name>
```

`make images` builds every `images/*.Dockerfile`. Each variant depends on the base, so
a base change is picked up automatically. Name a variant anything except an existing
make target (`install`, `build-image`, `images`, `aliases`, `autobuild-schedule`).

`make autobuild-schedule` keeps those images current without you remembering to. It
installs a `dev-agent-autobuild` systemd user service that runs `make images` in this
checkout, and dev-agent starts it in the background on the first run of each day, so a
new release of an agent is picked up while you work rather than the next time you think
of it. The build is a normal cached docker build: nothing to do usually costs seconds.

```sh
make autobuild-schedule
journalctl --user -fu dev-agent-autobuild   # watch a rebuild
```

Re-run `make install` afterwards if your `dev-agent` predates this, since the script is
what starts the service. `DEV_AGENT_NO_AUTOBUILD=1` skips the check for one run, and
removing `~/.config/systemd/user/dev-agent-autobuild.service` turns it off for good.

Name a variant `images/custom*.Dockerfile` to keep it out of git and still have
`make images` (and so the autobuild) build it. Custom variants build after the stock
ones, so one can start `FROM dev-agent:full`:

```dockerfile
# images/custom-full-aws.Dockerfile
FROM dev-agent:full

RUN apt-get update \
    && apt-get install -y --no-install-recommends unzip \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-$(uname -m).zip" -o /tmp/awscli.zip \
    && unzip -q /tmp/awscli.zip -d /tmp \
    && /tmp/aws/install \
    && rm -rf /tmp/aws /tmp/awscli.zip
```

```sh
make custom-full-aws                          # builds every stock variant first, then this
dev-agent --image custom-full-aws claude .
```

`make aliases` picks custom variants up like any other (`dev-agent-custom-full-aws`).

`make aliases` saves typing `DEV_AGENT_IMAGE=` by hand — it writes one alias per
variant to `~/.bashrc`:

```sh
make aliases
source ~/.bashrc
dev-agent-php claude .       # DEV_AGENT_IMAGE=dev-agent:php dev-agent claude .
```

The aliases go in a marked block, so re-running after adding a variant rewrites the
block rather than appending a second copy, and deleting the block removes them all.
`make aliases BASHRC=~/.bash_aliases` writes somewhere else.

These ship, and are meant to be copied and edited rather than maintained as a
catalogue:

| Variant | Contents |
| --- | --- |
| `go` | `golang-go` |
| `java` | `default-jdk`, `maven` |
| `php` | PHP 8.5 (`cli`, `xml`, `mbstring`, `curl`, `zip`) plus upstream `composer` |
| `ruby` | `ruby-full` |
| `rust` | `rustc`, `cargo` from apt |
| `rustup` | current Rust via the rustup installer |
| `full` | all of the above except `rustup`, plus Playwright with headless Chromium and Firefox |

A fresh LTS starts close to upstream — 26.04 carries rustc 1.93, Go 1.26, PHP
8.5 — and then holds still for years while upstream moves. `rustup.Dockerfile` is
the escape hatch for when that gap opens, and the same shape works for nvm,
sdkman, rbenv or pyenv: run the installer at build time into a system path such
as `/opt`, then point the tool's cache variable at `/home/agent`.

`php.Dockerfile` takes 8.5 straight from the archive. `PHP_VERSIONS` is a
space-separated build argument; the first entry becomes the default `php`, and
any others stay callable under their own names — though on 26.04 the archive
only has 8.5, and the `ondrej/php` PPA that carries the older ones has no
26.04 builds yet.

```sh
make php                                                    # PHP 8.5
```

To make a project always use its own image, export `DEV_AGENT_IMAGE` from a shell
alias, a direnv `.envrc`, or a small script in the project. To change the default
everywhere, set `default_image: full` in `~/.config/dev-agent/config.yml`;
`DEV_AGENT_IMAGE` and `--image` still override it.

A derived image has to leave the sandbox intact, since the flags come from the wrapper
and not from the image:

- **Install at build time only.** The container runs `--read-only`, so anything that
  writes outside `/tmp`, `/run` or `/home/agent` at runtime will fail. A tool that
  writes to a system directory needs an `ENV` redirecting it under `/home/agent`:
  `GEM_HOME` for `gem`, which otherwise uses `/var/lib/gems`, and `CARGO_HOME` for
  `cargo`, which needs a writable registry. See `images/ruby.Dockerfile` and
  `images/rustup.Dockerfile`.
- **Don't set `USER` or change `HOME`.** The wrapper passes `--user` and
  `HOME=/home/agent`, and `/home/agent` is a bind mount from your host. It does not
  exist during the build, so an installer that inspects `HOME` may need it overridden
  for that one `RUN`, as rustup does.
- **Don't remove the agents.** `dev-agent` runs `codex`, `claude` or `bash` as the
  container command.

Toolchain caches such as `~/.cargo`, `~/.m2` or `~/go` land in the shared home at
`~/.local/share/dev-agent/home`, so they persist between runs.

## Configuration

To pass options on every run, list them in `~/.config/dev-agent/config.yml`.
They go before the command line's, so the command line can override them;
`--no-proxy` undoes a default `--proxy` for a `--host-network` login:

```yaml
default_flags: --proxy
```

`~/.config/dev-agent/config.yml` lists extra host paths to expose, one per line:

```yaml
mounts:
  - ~/.gitconfig:/home/agent/.gitconfig:ro
  - ~/.ssh:/home/agent/.ssh:ro
  - ~/src/shared-lib:/shared
```

Each entry is `source:destination[:ro]`. `~` is expanded, the source must
already exist, and `:ro` makes the mount read-only. Everything else in the file
is ignored, so only the `mounts:` list matters.

Mounting credentials such as `~/.ssh` gives the agent the ability to use them.
Mount read-only, and only what the work actually needs.

The container's environment holds only what `dev-agent` sets. To add host
variables, name them in an `env:` list, which passes each one through from the
shell you run `dev-agent` from, when it is set there:

```yaml
env:
  - GH_TOKEN
  - AWS_*        # every AWS_ variable set in the shell
```

A `*` matches any run of characters. Patterns skip the variables `dev-agent`
sets itself rather than failing on them.

```sh
export GH_TOKEN="$(gh auth token)"
dev-agent claude .
```

To skip the `export`, point `env_script:` at a host script. It runs before
every launch, and each `KEY=VALUE` line it prints is added to the container's
environment; if it exits non-zero, the launch stops. It gets `DEV_AGENT_PROJECT` and
`DEV_AGENT_COMMAND`, so it can pick credentials per project.
[`env.sh.example`](env.sh.example) fetches a GitHub token and short-lived AWS
credentials:

```yaml
env_script: ~/.config/dev-agent/env.sh
```

```sh
#!/bin/sh
set -e
echo "GH_TOKEN=$(gh auth token)"
aws configure export-credentials --format env-no-export
```

Values are passed as bare `--env NAME`, so they never show up on docker's
command line. Values must fit on one line; mount a file for anything longer.
Variables `dev-agent` sets itself (`HOME`, the proxy and CA variables,
`DEV_AGENT_*`) cannot be overridden.

Like mounted credentials, any variable you pass is readable by the agent, and
the agent can send it anywhere it can reach. Prefer narrow, short-lived
credentials, such as a fine-grained GitHub token or STS session credentials,
and use `--proxy` to limit where they can go.

Under `--proxy`, agents can reach other containers, such as MCP servers, on a
docker network that the proxy joins and the agents do not. Name it in
`config.yml`:

```yaml
proxy_docker_network: mcp
```

```sh
docker network create --internal mcp
docker run -d --network mcp --name mcp-foo some/mcp-server
```

The agent then reaches `http://mcp-foo:8080` by name, through the proxy, so
the requests are logged and need an allow rule like any other host. Agents
still cannot reach each other. The network must be created with `--internal`,
or `dev-agent` refuses to start; a service that needs the internet joins a
second network of its own, and can then carry whatever the agent sends it
out. Only HTTP works, since the proxy is the only path; streamed (SSE)
responses are passed through as they arrive.

SSH works under `--proxy` too, for hosts you open explicitly. The image routes
`ssh` (and so `git` over SSH) through the proxy as a CONNECT tunnel, and the
proxy lets a raw TCP stream through only when a `tunnel` rule names its host and
port. Every attempt is logged, allowed or not:

```yaml
rules:
  - {match: "github.com:22", action: tunnel, note: git over ssh}
```

An `allow` rule never opens raw TCP; it is for HTTP. A `tunnel` rule on the
bare host (`github.com`) would open every port, and would also stop the proxy
inspecting HTTPS to it, so name the port.

The container's own resolver answers only container names under `--proxy`, so
`dig example.com` finds nothing. The proxy answers DNS itself:
`dig @dev-agent-proxy example.com`. Every query is logged, `deny` rules apply
to names, and names that resolve to private addresses are refused. Note that
this gives an agent a way to send data out in the names it looks up; the log
shows them, and `lockdown` stops them.

Claude skills of your own go in `~/.config/dev-agent/skills/<name>/SKILL.md`.
Each launch of `claude` copies every one into the agent's HOME, so they can
describe this machine (its MCP services, accounts, config) without that ending
up in a repository. Deleting one on the host does not remove the copy; delete
it from `~/.local/share/dev-agent/home/.claude/skills` too. `egress-policy` is
the exception: it is copied only under `--proxy`. Every copied skill is also
listed in a marked block in the agent's `~/.claude/CLAUDE.md`, telling claude to
invoke it at the start of each session.

To let claude edit those skills in place, run with `--skills-rw` (or put it in
`default_flags:`). Each skill directory is then bind-mounted read-write at
`~/.claude/skills/<name>` instead of copied, so an edit made inside the
container lands in `~/.config/dev-agent/skills` directly, with no trip through
the outbox. `egress-policy` is still copied, never mounted.

This is off by default for a reason: the skills are invoked at the start of
every session, so any agent run with `--skills-rw`, including one steered by a
prompt injection in the project it is working on, can plant instructions that
every later agent follows, in every project. Keep `~/.config/dev-agent/skills`
in git and review `git diff` after a run that used it.

Environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `DEV_AGENT_IMAGE` | `dev-agent:ubuntu26` | Image to run. |
| `DEV_AGENT_HOME` | `~/.local/share/dev-agent/home` | Host directory mounted at `/home/agent`. |
| `DEV_AGENT_CONFIG` | `~/.config/dev-agent/config.yml` | Config file path. |
| `DEV_AGENT_MIRROR` | `1` | Set to `0` to mount projects at `/workspace` by default, as `--workspace` does. |
| `DEV_AGENT_SKIP_GIT_CHECK` | unset | Set to any value to silence the warning about a host git older than 2.48. |

## Removing persistent state

To force a fresh login, or to wipe an agent's config:

```sh
rm -rf ~/.local/share/dev-agent/home
```

## Caveats

- Network access is not restricted. The agents need it to reach their APIs, and
  so does anything they run in your project.
- Pasting images into Claude code is broken
- The container is told where the project sits on the host, since that is the
  path it is mounted at. It still cannot read a thing outside the mount, but
  if you would rather not hand over even the path, run with `--workspace`.
- Anything you mount as the project directory is fully writable by the agent.
  Use the agent's own approval settings if you want a further check on that.
- Codex's bubblewrap sandbox usually cannot start inside the container, since
  creating a user namespace is denied there; see "Codex's own sandbox does not
  run in here".
- Docker or Podman on Linux is assumed; the `--user` mapping and bind mount semantics
  differ on Docker Desktop for macOS and Windows.
