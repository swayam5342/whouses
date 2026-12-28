# What watching costs

`check` and `rotate` stop every program they hook for a moment at each TLS write and,
with HTTP/2, at each request or header. `scan` hooks nothing.

These are the worst case: the load generator, the server and whouses share the same CPUs, all of
them busy, and the responses are 1 KiB with no work behind them.

| Load | Requests/s without | with | change | p99 without | with | Range of change per round |
|---|---|---|---|---|---|---|
| nginx (OpenSSL) server, HTTP/1.1 | 156415 | 117697 | -22% | 0.57 ms | 0.68 ms | -50% to +1% |
| Go server, HTTP/1.1 | 122149 | 104961 | -12% | 0.72 ms | 0.85 ms | -39% to -7% |
| Go server, HTTP/2 | 76346 | 63305 | -18% | 0.92 ms | 1.15 ms | -37% to -10% |
| Go server and client, HTTP/1.1 | 110405 | 81480 | -25% | 0.80 ms | 0.99 ms | -40% to +1% |
| Go server and client, HTTP/2 | 76399 | 32070 | -57% | 0.93 ms | 2.00 ms | -61% to -31% |

Medians of 9 rounds of 1.2 s with 16 connections, on 5 CPUs of a laptop's virtual machine (Docker
Desktop, Linux 6.6.114). The machine was not idle otherwise, so the rounds differ a lot. In the
"server" rows the load generator can't be hooked, so only the server pays.

- As CPU time, if all 5 CPUs were busy, that is about 7 to 13 µs more per request for a server, and
  90 µs for a Go HTTP/2 client and server together. At 1,000 requests per second it is about 1% and
  9% of one CPU.
- A client costs more than a server because its HTTP/1.1 requests are copied to whouses and its
  HTTP/2 headers are searched. What a server sends is ignored after the first check.
- Go HTTP/2 costs the most because the hook runs once per header.

Not measured: physical machines, arm64, kernels before 6.6 (which hook in another way), OpenSSL and
nghttp2 clients, and large uploads.

To measure on your own machine, from the repository root:

```
docker build -t whouses-test test
docker run --rm --privileged -v "$PWD:/src" whouses-test python3 test/overhead/run.py
```
