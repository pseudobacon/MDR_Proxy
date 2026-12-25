# Linux port

The proxy itself is platform-independent: TypeScript on Node.js built-ins only,
no GUI, no native modules. The phone still runs Android/iOS SoundConnect; Linux
is only the host running the MITM proxy / firmware downloader.

## Decision (recorded baseline)

- **Targets:** glibc Linux, `x86_64` and `arm64`. Bundled Node archives are
  glibc-linked; musl/Alpine is **not** supported by the bundled runtime
  (install a musl Node from your distro if you use Alpine).
- **Node:** `>=20` (engines), CI on Node 20/22/24/26. Release archives
  bundle the newest CI-tested LTS (20/22/24/26) fetched from nodejs.org at
  release
  time, exactly like the Windows zip. `run.sh` prefers the bundled `./node`,
  else system Node >= 20.
- **Windows kept:** `MDR_Proxy.zip` (win-x64, `run.cmd`) is built alongside
  `MDR_Proxy-linux-{x64,arm64}.tar.gz` (`run.sh`) on new SoundConnect majors.
- **No XDG move:** `firmware/` and `mdrdownload.json` stay next to the script
  (CI commits them). `mdrproxy.ts`/`mdrdownload.ts`/`mdr.ts` now resolve state
  from `__dirname`, not the caller's CWD.

## Build / test

```sh
npm ci
npm run build   # tsc -> mdr.js, mdrproxy.js, mdrdownload.js, sony-crypto.js
npm test        # build + offline node:test suite (no Sony network)
```

## Run (from source)

```sh
npm ci && npm run build
# generate certs first: security/mdrproxy.sh  (or openssl, see security/README.md)
./run.sh        # or: node mdrproxy.js
# firmware downloader: MDR_SCAN_IDS=false npm run download
```

`run.sh` is CWD-independent and needs no display. The proxy listens on
`0.0.0.0:8848` (configure your firewall / phone proxy accordingly); Ctrl-C /
SIGTERM shuts both servers down.

## Prerequisites (security/mdrproxy.sh)

| Distro | Packages |
| --- | --- |
| Debian/Ubuntu | `curl jq wget openssl zip default-jdk` |
| Fedora | `curl jq wget openssl zip java-17-openjdk` (adjust version) |
| Arch | `curl jq wget openssl zip jdk-openjdk` |

Arch/CachyOS: `sudo pacman -S nodejs npm curl jq wget openssl zip jdk-openjdk` (CachyOS inherits Arch's packages; `run.sh` needs no display and works from any shell).

## Known limits

- `des-ede3` / `aes-128-ecb` are legacy ciphers; verified on OpenSSL 3/4 with
  Node 20–26 in the offline tests. No `--openssl-legacy-provider` is used.
- `security/mdrproxy.sh` uses GNU `sed -i` (fine on Linux, not macOS).
- Live Sony endpoint access is not exercised in CI; run `MDR_SCAN_IDS=false`
  manually to sanity-check `mdrdownload`.
