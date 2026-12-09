# nylon on OpenWrt (x86_64)

This directory contains everything needed to build and run nylon directly on
an x86_64 OpenWrt 25.12.x device — a PC-based router or a VM.

 nylon is a pure-Go, statically linked program (`CGO_ENABLED=0`): it has no
libc dependency, so the same binaries produced here also work when built
cross-compiled in the OpenWrt SDK or Docker. Verified targets for this
branch: linux/amd64 (and the fix in this branch additionally unblocks
32-bit/arm targets, though they are not the focus here).

## 1. Device requirements

| Resource | Requirement |
| --- | --- |
| OpenWrt | 25.12.x, target x86_64 |
| Disk | ~3 GB free on the root filesystem (Go toolchain ~250 MB + module cache ~700 MB + build cache ~1 GB + sources ~50 MB) |
| RAM | ≥2 GB to build `nylon`; `nylon-lb` wants more — add swap or use `BUILD_LB=0` on small systems |
| Network | internet access to github.com and go.dev / proxy.golang.org |
| Packages | `git` **+ `git-http`** (HTTP remote helpers), `ca-bundle`, `kmod-tun` (installed by the script); `nftables` kernel modules are part of the default 25.12 firewall (fw4) |

## 2. Build on the device

### One-shot (recommended)

```sh
# from the repo checkout, or after downloading build-on-device.sh to the device:
sh openwrt/build-on-device.sh          # builds nylon AND nylon-lb
BUILD_LB=0 sh openwrt/build-on-device.sh   # nylon only (lighter, less RAM)
```

The script is idempotent: it installs the Go toolchain under `/opt/go`,
clones the branch to `/opt/nylon-src`, builds and installs the binaries to
`/usr/bin`. Re-running it updates the sources and rebuilds.

### Manual steps (what the script does)

```sh
opkg update && opkg install git ca-bundle kmod-tun

cd /opt
wget -O go.tgz https://go.dev/dl/go1.26.3.linux-amd64.tar.gz
tar -xzf go.tgz               # -> /opt/go
export GOROOT=/opt/go
export PATH=/opt/go/bin:$PATH
export CGO_ENABLED=0
export GOTOOLCHAIN=local      # go.mod pins go 1.26.3; do not auto-download

git clone --depth 1 -b openwrt_x86_64 https://github.com/RTechSn/nylon.git nylon-src
cd nylon-src

go build -trimpath -ldflags "-s -w" -o /usr/bin/nylon ./cmd/nylon
go build -trimpath -ldflags "-s -w" -o /usr/bin/nylon-lb ./cmd/nylon-lb
```

Why this works on OpenWrt even though it uses musl instead of glibc: the Go
toolchain itself is static, and with `CGO_ENABLED=0` the produced binaries
are static as well — no gcc, no libc headers, no SDK needed.

If the build is killed near the end, you almost certainly hit the OOM killer.
Check `dmesg | grep -i oom`, then add swap (see Troubleshooting) or set
`BUILD_LB=0`.

## 3. Install the service (procd)

```sh
cp openwrt/nylon.init  /etc/init.d/nylon && chmod +x /etc/init.d/nylon
cp openwrt/nylon.config /etc/config/nylon

mkdir -p /etc/nylon
cp openwrt/node.yaml.sample /etc/nylon/node.yaml
nylon genkey            # private key -> stdout (paste into node.yaml), public -> stderr
```

Then create `/etc/nylon/central.yaml` — start from
`example/sample-central.yaml` in the repo and put the **public key** of this
node into its `routers:` entry (`pubkey:`).

```sh
/etc/init.d/nylon enable
/etc/init.d/nylon start
logread -f | grep nylon    # watch the log
```

Service management:

| Action | Command |
| --- | --- |
| start/stop | `/etc/init.d/nylon start` / `stop` |
| re-read config without restart | `/etc/init.d/nylon reload` (calls `nylon reload`, IPC to the running daemon) |
| change UCI options | edit `/etc/config/nylon` (`enabled`, `config_dir`, `verbose`, `extra_args`) |

## 4. Networking & firewall notes

- nylon needs `/dev/net/tun` — that is the `kmod-tun` package.
- nylon owns **its own nftables table `nylon`** (used for obfuscation
  port-hopping redirects). It does not touch fw4's table, so the two coexist
  without conflicts. Do not delete the `nylon` table in your firewall rules.
- The mesh TUN interface (default name `nylon`) is not part of any fw4 zone
  by default. To bridge mesh traffic into your LAN/WAN zones, create a zone
  for it in `/etc/config/firewall`, or use `post_up:` in `node.yaml`
  (see `example/sample-node.yaml`) for custom nft rules.
- `use_system_routing: false` (the default) keeps nylon from touching the
  system routing table; peers deliver packets through the TUN interface.
  Only set `use_system_routing: true` if you want nylon to install routes
  itself — on a router that also runs fw4, the default is usually safer.

## 5. Troubleshooting

- **Build dies / `signal: killed`** — OOM. Add swap:
  ```sh
  dd if=/dev/zero of=/opt/swapfile bs=1M count=2048
  mkswap /opt/swapfile && swapon /opt/swapfile
  ```
  (busybox `mkswap`/`swapon` are included in default OpenWrt). Rebuild.
- **`git: 'remote-https' is not a git command` / `remote helper 'https'
  aborted session`** — the minimal OpenWrt `git` package does not ship HTTP
  remote helpers. Fix: `opkg install git-http`. The build script installs
  `git-http` automatically and, if cloning still fails, falls back to a
  plain tarball download (no git needed).
- **`git clone` fails with TLS errors** — `opkg install ca-bundle`.
- **`open /dev/net/tun: no such device`** at runtime — `opkg install kmod-tun`.
- **`go: download ... connection refused`** — proxy.golang.org must be
  reachable; check DNS (`nslookup proxy.golang.org`).
- **UDP 57175 blocked** — nylon's mesh port must be open on the WAN edge if
  peers connect from outside; allow it in `/etc/config/firewall`.
- **daemon logs** — `logread | grep nylon` (procd sends stdout/stderr to syslog).

## 6. Alternatives to building on the device

- **OpenWrt SDK cross-build**: build a proper `.ipk` with the SDK's
  `lang/go` host toolchain (Go 1.26 in the 25.12 feed) — recommended once
  the device config is stable, for reproducible image builds.
- **Cross-compile from any machine**: `CGO_ENABLED=0 GOOS=linux GOARCH=amd64
  go build -trimpath -ldflags "-s -w" -o nylon ./cmd/nylon` and scp the
  binary over. Identical result, zero on-device resources.
- The `Makefile` in the repo root has `make build` equivalents for
  developers with a full toolchain.

## 7. What this branch changes upstream

- `polyamide/conn/tos_control_linux.go`: portable `Cmsghdr.Len` store — the
  previous `uint64()` conversion broke 32-bit Linux builds (arm/mips). On
  amd64 the generated code is equivalent to the old behavior.
- `openwrt/`: this directory (build script, procd init, UCI config, samples).
