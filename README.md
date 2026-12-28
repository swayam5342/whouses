<div align="center">

<img src="docs/icon.svg" width="88" height="88" alt="whouses">

# whouses

**Know who still uses a key before you revoke it.**

`whouses` is a Linux command-line tool, written in **Go** and **eBPF**. Give it a key you already have, and it lists the processes on the host that **hold** it, the ones that **send** it over TLS, and the ones it **could not check**. It needs no proxy and no change to your programs, and it never prints or saves the key.

[![Go](https://img.shields.io/badge/Go-1.27.4%2B-4cb3f0?style=flat-square&logo=go&logoColor=white&labelColor=0d3a55)](go.mod)
[![Platform](https://img.shields.io/badge/platform-Linux%205.15%2B-4cb3f0?style=flat-square&logo=linux&logoColor=white&labelColor=0d3a55)](#prerequisites)
[![Probes](https://img.shields.io/badge/probes-eBPF%20with%20CO--RE-4cb3f0?style=flat-square&logo=ebpf&logoColor=white&labelColor=0d3a55)](#how-it-works)
[![Architectures](https://img.shields.io/badge/arch-amd64%20%7C%20arm64-4cb3f0?style=flat-square&labelColor=0d3a55)](#prerequisites)
[![Licence](https://img.shields.io/badge/licence-GPL--2.0--or--later-4cb3f0?style=flat-square&labelColor=0d3a55)](LICENSE)

[Quick start](#running-the-tool) &nbsp;&middot;&nbsp; [Commands](#commands) &nbsp;&middot;&nbsp; [Verdicts](#verdicts-and-exit-codes) &nbsp;&middot;&nbsp; [Limits](#limits) &nbsp;&middot;&nbsp; [Overhead](OVERHEAD.md)

</div>

<br>

## Table of Contents

| | |
| :--- | :--- |
| **Overview** | [How It Works](#how-it-works) &middot; [What It Can Read](#what-it-can-read) |
| **Setup** | [Prerequisites](#prerequisites) &middot; [Running the Tool](#running-the-tool) &middot; [Option A: Release Binary (Recommended)](#option-a-release-binary-recommended) &middot; [Option B: From Source](#option-b-from-source) |
| **Use** | [Commands](#commands) &middot; [Options](#options) &middot; [Verdicts and Exit Codes](#verdicts-and-exit-codes) &middot; [Examples](#examples) |
| **Reference** | [Limits](#limits) &middot; [Security](#security) &middot; [Architecture](#architecture) &middot; [Licence](#licence) &middot; [Verification & Testing](#verification--testing) |

<br>

## How It Works

| | Step | What happens |
| :---: | :--- | :--- |
| 1 | **Encode** | The key is turned into every form it may appear in: raw, URL-encoded, JSON-escaped, and Base64 at all 3 alignments (without `--kind`, or with `basic`). |
| 2 | **Hook** | eBPF probes attach to the TLS code of running programs, where data is still plaintext. New programs are hooked as they start. |
| 3 | **Watch** | What each program sends is searched for the key, also when the key is split across writes. |
| 4 | **Account** | Each program's outbound connections are compared with the TLS sessions that could be read. A program with a connection left over is `BLIND`. |
| 5 | **Scan** | When the watch ends, the environment and arguments of every process are searched for the key. |
| 6 | **Judge** | The report ends with one verdict and a matching exit code. |

Processes are grouped by container, then systemd unit, then program path and user.

> [!IMPORTANT]
> `whouses` never says that a key is safe to revoke. Its best verdict is `NO USE SEEN`, for this host and the time it watched. A job that runs once a month needs a watch that long.

<br>

## What It Can Read

| Traffic | Read | Notes |
| :--- | :---: | :--- |
| HTTP/1.1 over OpenSSL | Yes | Shared, bundled with the program, or static with symbols, as in Node. |
| HTTP/2 over OpenSSL | Yes | With nghttp2, as curl and Node use. |
| HTTP/1.1 and HTTP/2 from Go | Yes | Built with Go 1.17 or later (1.18 on arm64), stripped or not. |
| GnuTLS, NSS, rustls, Java | No | Listed as `BLIND`. |
| HTTP/3 (QUIC) | No | Listed as `BLIND` when it uses UDP port 443. |
| Traffic without TLS | No | Listed as `BLIND`. |

<br>

## Prerequisites

| Requirement | When |
| :--- | :--- |
| **Linux 5.15 or later, with BTF** | To watch traffic (`check`, `rotate`). `scan` uses no eBPF. |
| **amd64 or arm64** | Always. |
| **Root, in the host's PID namespace** | To see every process. |
| **cgroup v2** | For container and systemd unit names in reports. |
| **Go 1.27.4 or later** | Only to build from source. |
| **Docker** | Only to rebuild the BPF code or run the live tests. |

> [!NOTE]
> The live tests run on amd64 and arm64. Kernels before 6.6, which need another way to attach the probes, have not been tested yet.

<br>

## Running the Tool

### Option A: Release Binary (Recommended)

```bash
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
curl -fLO "https://github.com/swayam5342/whouses/releases/latest/download/whouses_linux_$ARCH.tar.gz"
curl -fLO https://github.com/swayam5342/whouses/releases/latest/download/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "whouses_linux_$ARCH.tar.gz" whouses
```

### Option B: From Source

```bash
git clone https://github.com/swayam5342/whouses.git
cd whouses
CGO_ENABLED=0 GOOS=linux go build -o whouses ./cmd/whouses
```

Either way you get one static binary, with the BPF code inside.

### First Steps

**1. Check that a watch works on this host**

```bash
sudo ./whouses doctor
```

**2. See who holds the key**

```bash
sudo ./whouses scan
```

It asks for the key without showing it.

**3. Watch who sends it**

```bash
sudo ./whouses check --key-stdin --watch 7d < key.txt
```

> [!TIP]
> Ctrl-C ends a watch early and still prints the report. After a crash, a reboot or `SIGTERM`, run the same command again: it continues the watch and reports the time in between as a gap.

> [!NOTE]
> There is no `--key` flag, because other users can see command-line arguments.

<br>

## Commands

| Command | What it does | Watches traffic |
| :--- | :--- | :---: |
| `whouses scan` | Lists the processes that hold the key now. | No |
| `whouses check --watch TIME` | Watches who sends the key, then scans. | Yes |
| `whouses rotate --old-key-file F --new-key-file F --watch TIME` | Watches two keys, and shows which programs have moved to the new one. | Yes |
| `whouses doctor` | Shows whether a watch works on this host, and which running programs it could read. Needs no key. | No |

### Report Lines

| Line | Meaning |
| :--- | :--- |
| `SENDING` | Sent the key during the watch. `xN` counts write attempts, and the host is what the client claimed. |
| `HOLDING` | Has the key in its environment or arguments. Only the variable's name is shown. |
| `BLIND` | Could not be checked. The reason follows. |
| `ACCEPTED` | Could not be checked, but you vouched for it with `--accept-blind`. |
| `GAP` | Something that affects the whole report, such as time when the tool was not running. |

### Rotation States

| State | Meaning |
| :--- | :--- |
| `OLD` | Sent only the old key. |
| `MIXED` | Sent both, and the old one last or within the `--settle` time. |
| `SWITCHED` | Sent the new key, and not the old one for the `--settle` time. |
| `NEW` | Sent only the new key, but was watched for less than the `--settle` time. |
| `UNSEEN` | Holds a key, but sent neither. |

<br>

## Options

| Option | Commands | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `--watch TIME` | `check`, `rotate` | required | How long to watch, such as `90m`, `12h` or `7d`. |
| `--key-stdin` | `scan`, `check` | prompt | Read the key from standard input. |
| `--old-key-file F`, `--new-key-file F` | `rotate` | required | Files that hold the two keys. |
| `--settle TIME` | `rotate` | `1h` | How long a program must go without the old key to be `SWITCHED`. |
| `--kind KIND` | `scan`, `check`, `rotate` | all forms | `bearer`, `basic`, `aws` or `signing`. |
| `--accept-blind UNIT` | `check`, `rotate` | none | Vouch for a program that can't be read, by its name in the report. Repeatable. |
| `--label NAME` | `scan`, `check` | none | A name for the key, to compare reports between hosts. |
| `--files PATH` | `scan`, `check` | none | Also search this file. Repeatable. |
| `--state-dir DIR` | `scan`, `check`, `rotate` | `/var/lib/whouses` | Where the fingerprint secret and unfinished watches are kept. |
| `--keep-privileges` | all | off | Keep all of root's capabilities. See [Security](#security). |
| `--json` | `scan`, `check`, `rotate` | off | Print JSON. |

| Kind | Handling |
| :--- | :--- |
| `aws` | Two lines: the access key ID, then the secret. Requests carry only the ID, so that is what a watch can find. |
| `signing` | For keys that only sign, such as a JWT signing key. They are never sent, so only `scan` accepts them. |

Keys shorter than 12 bytes are refused, because they would match by accident.

<br>

## Verdicts and Exit Codes

The first one that applies is used. For `rotate`, the verdict is about the old key.

| Verdict | Exit code | When |
| :--- | :---: | :--- |
| `NOT SAFE TO REVOKE` | `10` | A program sent the key. For `rotate`: a program is `OLD` or `MIXED`. |
| `STILL HELD` | `11` | A process holds the key, but nothing was seen sending it. |
| `INCONCLUSIVE` | `12` | No process was found with the key, but something could not be checked, or a file searched with `--files` has it. A clean `scan` always ends here, because it does not watch traffic. |
| `NO USE SEEN` | `0` | Watched, with nothing found, nothing blind and no gaps. |
| none | `1` | The tool failed. For `doctor`: a watch would not work. |

<br>

## Examples

The output comes from a test container and made-up keys. Lines about other programs were removed.

<details open>
<summary><b>Watch who sends a key</b> (<code>check</code>)</summary>

```bash
sudo ./whouses check --key-stdin --watch 9s < key.txt
```

```text
key 5727d612eb7f   watched 9s on 4717b3d3eab1 at 2026-12-28T19:37:07Z   sending: watched

SENDING  /usr/bin/python3.11 uid 0  pid 88  to 172.17.0.2:8443 (claimed)  last 2s ago  x8
HOLDING  /usr/bin/sleep uid 1000    pid 57  environ:API_KEY
GAP       not in the host PID namespace, so processes outside this namespace (container or WSL distribution) are missing

Loopback and Unix socket connections are not checked for traffic that no probe can read.

Verdict: NOT SAFE TO REVOKE (1 workload is sending this key)
```

`5727d612eb7f` is a fingerprint. It differs between hosts and does not reveal the key.

</details>

<details>
<summary><b>Follow a rotation</b> (<code>rotate</code>)</summary>

```bash
sudo ./whouses rotate --old-key-file old.txt --new-key-file new.txt --watch 9s --settle 2s
```

```text
old key 5727d612eb7f   new key cd74e242c25e   watched 9s on 4717b3d3eab1 at 2026-12-28T19:37:16Z

UNSEEN    /usr/bin/sleep uid 1000    old: never sent, held in environ:API_KEY  new: never sent
SWITCHED  /usr/bin/python3.11 uid 0  old: last 6s ago x1                       new: last 2s ago x6
GAP       not in the host PID namespace, so processes outside this namespace (container or WSL distribution) are missing

Loopback and Unix socket connections are not checked for traffic that no probe can read.

Verdict: STILL HELD (the old key is still held)
```

</details>

<details>
<summary><b>Read the result in a script</b> (<code>scan --json</code>)</summary>

```bash
sudo ./whouses scan --key-stdin --json < key.txt
```

```json
{
  "host": "9f57e46d0504",
  "time": "2026-12-28T19:35:35Z",
  "fingerprint": "84481e60f43a",
  "watched_seconds": 0,
  "downtime_seconds": 0,
  "sending_status": "not watched",
  "verdict": "STILL HELD",
  "sending": [],
  "holding": [
    {
      "workload": { "kind": "exe", "name": "/usr/bin/sleep uid 1000" },
      "processes": [
        { "pid": 58, "start_ticks": 30081351, "where": ["environ:API_KEY"] }
      ],
      "process_count": 1
    }
  ],
  "files": [],
  "blind": [],
  "accepted": [],
  "gaps": ["pid-namespace"],
  "notes": []
}
```

</details>

<details>
<summary><b>Check the host first</b> (<code>doctor</code>)</summary>

```bash
sudo ./whouses doctor
```

```text
ok    kernel      Linux 6.6.114.1-microsoft-standard-WSL2 on amd64, with BTF
ok    privileges  has what a watch needs
WARN  namespace   not in the host PID namespace, so processes outside this namespace (container or WSL distribution) are missing
ok    cgroups     version 2
ok    probes      load and attach, through uprobe_multi

Running programs that contain TLS code:

HOOKED  /usr/bin/containerd uid 0  pid 62  Go
HOOKED  /usr/bin/dockerd uid 0     pid 99  Go

TLS code that can't be recognised is not listed, such as rustls, Java's, and OpenSSL built
into a program without symbols. A watch lists such a program as BLIND once it connects.
```

</details>

<br>

## Limits

| Area | Limit |
| :--- | :--- |
| **Environment** | Read as it was when the program started. Later changes are missed, and child processes inherit variables they may never use. |
| **Files and vaults** | A key that a program loads from a file or a vault is not seen as held. `--files` searches a file, but that does not show who loaded it. |
| **New programs** | A program whose TLS library was not hooked before can send its first request too early to be read. If that is noticed, it is `BLIND` with `hooked-late`. |
| **Local connections** | Loopback and Unix socket connections are not checked for unreadable traffic, and TLS sessions over them can hide other connections of the same program. |
| **Large writes** | Only the first 36 KiB of one write and the first 64 headers of an nghttp2 request are searched. Longer ones make the program `BLIND`. |
| **Servers** | What a server sends in its replies does not count as sending. |
| **Speed** | Watching slows down programs that send or serve many small requests: 12 to 22% fewer requests per second for a saturated server, and 57% fewer for a Go HTTP/2 client and server together. See [OVERHEAD.md](OVERHEAD.md). |

<br>

## Security

> [!WARNING]
> While it watches, `whouses` can read what every hooked program sends over TLS. Treat it like any other tool that runs as root.

| Measure | Detail |
| :--- | :--- |
| **No output of secrets** | No option prints the key or captured data. Every report, state file and error is searched for the key before it is written. |
| **No network** | The tool sends nothing. |
| **Fewer privileges** | Before it reads the key, it gives up root's capabilities except `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`. To watch, it also keeps `CAP_BPF`, `CAP_PERFMON` and `CAP_CHECKPOINT_RESTORE`, and `CAP_SYS_ADMIN` on kernels without `uprobe_multi` (before 6.6). |
| **Matching in the kernel** | HTTP/2 header values without the key stay in the kernel, except `:authority`. BPF maps hold keyed hashes, never the key. |
| **Memory** | Core dumps are off, the process can't be attached to by the same user, and key buffers are overwritten after use. |

What remains exposed:

- Root can read the tool's memory, and captured writes stay in the ring buffer until they are overwritten.
- Go's garbage collector may leave copies of the key in memory.
- Someone with the state directory, or a dump of the BPF maps, can test guesses at the key. That matters for weak passwords, not for random API keys.

<br>

## Architecture

| Package | Responsibility |
| :--- | :--- |
| [`cmd/whouses`](cmd/whouses) | Command line, privileges, `doctor`. |
| [`tlsprobe`](tlsprobe) | BPF programs, and finding and hooking TLS code. |
| [`procinfo`](procinfo) | Names a process by container, unit or program. |
| [`internal/needle`](internal/needle) | Encoded forms of the key, and its fingerprint. |
| [`internal/procscan`](internal/procscan) | Searches environments and arguments. |
| [`internal/match`](internal/match) | Searches each connection, across writes. |
| [`internal/coverage`](internal/coverage) | Finds programs whose traffic could not be read. |
| [`internal/watch`](internal/watch) | Ties events, matches and coverage together. |
| [`internal/report`](internal/report) | Verdicts, text and JSON. |
| [`internal/state`](internal/state) | Saves an unfinished watch, without the key. |

<br>

## Licence

`whouses` is free software: you can redistribute it and modify it under the terms of the [GNU General Public License](LICENSE), version 2 or, at your option, any later version. It comes with no warranty.

<br>

## Verification & Testing

**1. Tests that need no privileges**

```bash
go test ./...
```

**2. Live tests, with real Python, Node, curl, Go and rustls clients**

```bash
docker build -t whouses-test test
docker run --rm --privileged -v "$PWD:/src" whouses-test go test -race -count=1 ./...
```

The suite ends with a leak test, which searches everything the tool printed or saved for the test keys.

**3. Rebuild the BPF code, after changing `tlsprobe/probe.c`**

```bash
docker run --rm -v "$PWD:/src" whouses-test go generate ./tlsprobe
```

**4. Measure the overhead**

```bash
docker run --rm --privileged -v "$PWD:/src" whouses-test python3 test/overhead/run.py
```
