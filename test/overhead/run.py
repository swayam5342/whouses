"""Measures what the probes cost busy servers and clients. Takes about two and a half minutes.

From the repository root:
  docker build -t whouses-test test
  docker run --rm --privileged -v "$PWD:/src" whouses-test python3 test/overhead/run.py
"""
import os, signal, statistics, subprocess, sys, tempfile, time

ROUNDS = int(os.environ.get("ROUNDS", 9))
SECONDS = os.environ.get("SECONDS_EACH", "1.2")
CONNECTIONS = "16"

d = tempfile.mkdtemp()
os.chmod(d, 0o755)
subprocess.run(["go", "build", "-o", d + "/whouses", "./cmd/whouses"], check=True)
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                "-subj", "/CN=localhost", "-keyout", d + "/key", "-out", d + "/cert"], check=True, stderr=subprocess.DEVNULL)
with open(d + "/nginx.conf", "w") as f:
    f.write("""daemon off; worker_processes 2; pid %s/pid; error_log stderr;
events { worker_connections 1024; }
http { access_log off; keepalive_requests 100000000;
  server { listen 127.0.0.1:9001 ssl; ssl_certificate %s/cert; ssl_certificate_key %s/key; location / { return 200 "%s"; } } }
""" % (d, d, d, "x" * 1024))
servers = [subprocess.Popen(a) for a in (
    ["nginx", "-c", d + "/nginx.conf"],
    ["overhead", "serve", "h1", "127.0.0.1:9002", d + "/cert", d + "/key"],
    ["overhead", "serve", "h2", "127.0.0.1:9003", d + "/cert", d + "/key"],
)]
time.sleep(1)

# overhead-go1.16 can't be hooked, so with it only the server pays.
SCENARIOS = [
    ("nginx (OpenSSL) server, HTTP/1.1", "overhead-go1.16", "h1", 9001),
    ("Go server, HTTP/1.1", "overhead-go1.16", "h1", 9002),
    ("Go server, HTTP/2", "overhead-go1.16", "h2", 9003),
    ("Go server and client, HTTP/1.1", "overhead", "h1", 9002),
    ("Go server and client, HTTP/2", "overhead", "h2", 9003),
]
results = {}


def measure(state):
    for name, program, protocol, port in SCENARIOS:
        out = subprocess.run([program, "load", protocol, "https://127.0.0.1:%d/" % port, CONNECTIONS, SECONDS],
                             check=True, stdout=subprocess.PIPE).stdout
        results.setdefault((name, state), []).append([int(n) for n in out.split()])


def with_probes():
    w = subprocess.Popen([d + "/whouses", "check", "--key-stdin", "--watch", "1h", "--state-dir", d + "/state"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    w.stdin.write("made-up-key-that-nobody-sends-0123456789")
    w.stdin.close()
    for line in w.stderr:
        if "watching" in line:
            print(line.strip(), file=sys.stderr)
            break
    else:
        sys.exit("whouses did not start")
    measure("on")
    w.send_signal(signal.SIGINT)
    report = w.stdout.read()
    w.wait()
    if " 0 programs" in line or "could not be hooked" in report:
        sys.exit("the servers were not hooked, so there is nothing to measure:\n" + report)
    if "dropped" in report:
        print("the ring buffer overflowed", file=sys.stderr)


try:
    for i in range(ROUNDS):
        # Alternate the order, so that a slow drift of the machine cancels out.
        for step in (lambda: measure("off"), with_probes)[:: 1 if i % 2 == 0 else -1]:
            step()
finally:
    for s in servers:
        s.terminate()

print("Medians of %d rounds of %s s, %s connections, %d CPUs, Linux %s.\n" % (ROUNDS, SECONDS, CONNECTIONS, os.cpu_count(), os.uname().release))
print("| Load | Requests/s without | with | change | p99 without | with | Range of change per round |")
print("|---|---|---|---|---|---|---|")
for name, *_ in SCENARIOS:
    off, on = results[name, "off"], results[name, "on"]
    rps = [statistics.median(r[0] for r in x) for x in (off, on)]
    p99 = [statistics.median(r[2] for r in x) / 1000 for x in (off, on)]
    rounds = [100 * (b[0] / a[0] - 1) for a, b in zip(off, on)]
    print("| %s | %d | %d | %+.0f%% | %.2f ms | %.2f ms | %+.0f%% to %+.0f%% |" % (
        name, rps[0], rps[1], statistics.median(rounds), p99[0], p99[1], min(rounds), max(rounds)))
