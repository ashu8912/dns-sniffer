# dns-sniffer

A real-time DNS packet sniffer written in Go. It captures live DNS queries and responses on your network interface, matching them by transaction ID and displaying resolution times.

## Features

- Captures DNS queries and responses in real time using `libpcap`
- Matches queries to answers via DNS transaction IDs
- Displays resolution latency for each response
- Supports **A**, **AAAA**, **CNAME**, **MX**, **TXT** record types
- Automatic cleanup of stale unmatched queries (>1 min)

## Quick Start

```bash
# requires root/sudo for packet capture
sudo go run cmd/main.go
```

> **Note:** By default captures on `en0`. Edit the interface name in `cmd/main.go` if needed.

## Example Output

```
Query google.com A
google.com 142.250.183.14 (0.023000)s
Query github.com A
Cname Record github.com github.github.io (0.045000)s
```

---

## DNS Concepts

### A Record

Maps a domain to an **IPv4** address.

| Field | Value |
|-------|-------|
| Type  | `A`   |
| Query | `google.com` |
| Answer | `142.250.183.14` |

### AAAA Record

Maps a domain to an **IPv6** address (128-bit vs 32-bit for A — hence "quad-A").

```
google.com → 2404:6800:4007:836::2003
```

### CNAME Record

A **Canonical Name** record — an alias that points one domain to another.

```
www.amazon.com → CNAME → amazon.com → A → 54.239.28.85
```

This lets companies change infrastructure without breaking URLs. Commonly used by CDNs:

```
images.site.com → CNAME → cloudfront.net
```

### AA Flag (Authoritative Answer)

A DNS header flag indicating the responding server **owns the domain zone**.

- `AA = true` — the server is authoritative (e.g., `ns1.google.com` answering for `google.com`)
- `AA = false` — the server is just a recursive resolver forwarding cached results

### Class = IN

DNS supports multiple network classes (`IN`, `CH`, `HS`), but virtually everything on the internet uses **`IN`** (Internet).

---

## How It Works

1. Opens a live packet capture on the network interface with a BPF filter: `udp and port 53`
2. Parses the packet layers: **Ethernet → IP → UDP → DNS**
3. For **queries** (`QR=0`): stores the question and timestamp keyed by DNS transaction ID
4. For **responses** (`QR=1`): looks up the original query by ID, computes latency, and prints the result
5. A background goroutine cleans up unmatched queries older than 1 minute

## Dependencies

- [gopacket](https://github.com/google/gopacket) — packet processing in Go
- `libpcap` — must be installed on your system (`brew install libpcap` on macOS)