//go:build ignore

// Entry probes on OpenSSL, nghttp2, and Go's crypto/tls and HPACK encoder, plus the kernel's view of outbound connections, so that
// traffic no probe can read is noticed. Plaintext goes only to the ring buffer.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

typedef __u8 u8;
typedef __u16 u16;
typedef __u32 u32;
typedef __u64 u64;

char LICENSE[] SEC("license") = "GPL";

#define CHUNK 4096
#define MAX_CHUNKS 9 // Go copies bodies in 32 KiB writes
#define SMALL 512
#define MAX_HEADERS 64
#define WINDOW 12
#define BLOCK 64
#define MAX_SEARCHED (MAX_CHUNKS * CHUNK)
#define MAX_FORMS 16
#define MAX_HASHED 256
#define DUPLICATE_NS 1000000
#define MAX_PIDNS_DEPTH 8

#define AF_INET6 10
#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT 2
#define TCP_CLOSE 7
#define HTTPS __builtin_bswap16(443)

enum { KIND_WRITE, KIND_EXEC, KIND_CLIENT, KIND_CONNECT, KIND_GO_WRITE, KIND_FIELD, KIND_NGHTTP2 };
enum { PROBLEM_DROPPED, PROBLEM_READ_FAILED, PROBLEM_QUIC, PROBLEM_TRUNCATED };

// User-space registers. Written out so that no architecture's headers are needed.
#if defined(__TARGET_ARCH_x86)
struct regs {
	u64 r15, r14, r13, r12, bp, bx, r11, r10, r9, r8, ax, cx, dx, si, di, orig_ax, ip, cs, flags, sp, ss;
};
#define ARG1(r) ((r)->di)
#define ARG2(r) ((r)->si)
#define ARG3(r) ((r)->dx)
#define ARG4(r) ((r)->cx)
#define GO1(r) ((r)->ax)
#define GO2(r) ((r)->bx)
#define GO3(r) ((r)->cx)
#define GO4(r) ((r)->di)
#define GO5(r) ((r)->si)
#elif defined(__TARGET_ARCH_arm64)
struct regs {
	u64 x[31], sp, pc, pstate;
};
#define ARG1(r) ((r)->x[0])
#define ARG2(r) ((r)->x[1])
#define ARG3(r) ((r)->x[2])
#define ARG4(r) ((r)->x[3])
#define GO1(r) ((r)->x[0])
#define GO2(r) ((r)->x[1])
#define GO3(r) ((r)->x[2])
#define GO4(r) ((r)->x[3])
#define GO5(r) ((r)->x[4])
#endif

// Only the kernel fields used here. CO-RE finds their real offsets.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct ns_common {
	unsigned int inum;
};
struct pid_namespace {
	struct ns_common ns;
};
struct upid {
	int nr;
	struct pid_namespace *ns;
};
struct pid {
	unsigned int level;
	struct upid numbers[1];
};
struct task_struct {
	struct task_struct *group_leader;
	struct pid *thread_pid;
	u64 start_boottime;
};
struct in6_addr {
	u8 bytes[16];
};
struct sock_common {
	u32 skc_daddr;
	u16 skc_dport;
	u16 skc_num;
	u16 skc_family;
	struct in6_addr skc_v6_daddr;
};
struct sock {
	struct sock_common __sk_common;
};
struct msghdr {
	void *msg_name;
};
#pragma clang attribute pop

struct origin {
	u64 start; // ns after boot
	u32 pid; // in the namespace of the program that loaded this; 0 if not visible there
	u32 pad;
	char comm[16];
};

struct header {
	struct origin from;
	u64 conn;
	u32 kind;
	u32 offset;
	u32 len;
	u32 truncated;
	char name[16]; // start of the header name, for KIND_FIELD
};

struct connect_event {
	struct header h;
	u8 remote[16]; // IPv4 is mapped into IPv6
	u16 remote_port;
	u16 local_port;
	u32 pad;
};

struct problem {
	u64 start;
	u32 pid;
	u32 what;
};

struct session {
	u64 conn;
	u32 tgid;
	u32 pad;
};

struct write_event {
	struct header h;
	char data[CHUNK];
};

struct small_event {
	struct header h;
	char data[SMALL];
};

struct nghttp2_nv {
	u64 name, value, name_len, value_len;
	u8 flags;
};

struct last_write {
	u64 sp, conn, buf, len, cookie, time;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 << 20);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} lost SEC(".maps");

// Addresses and times only, never plaintext.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, u64);
	__type(value, struct last_write);
} last_writes SEC(".maps");

// Processes with something that was not captured. The value is the process name.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct problem);
	__type(value, char[16]);
} problems SEC(".maps");

// Sessions that accept connections. What a server answers is not a use of the key.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct session);
	__type(value, u8);
} servers SEC(".maps");

// Outbound sockets that are still connecting, with the process that opened them.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, u64);
	__type(value, struct origin);
} connecting SEC(".maps");

const volatile u32 pidns_inum;

// Hashes of what to look for in header values; see filter.go. Never the values.
struct form {
	u64 hash;
	u32 len;
	u32 pad;
};
const volatile u64 sip_key[2];
const volatile u64 multiplier;
const volatile u64 leaving;
const volatile u32 form_count;
const volatile struct form forms[MAX_FORMS];
const volatile u64 windows[1024];

static __always_inline void identify(struct origin *o)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	struct task_struct *leader = BPF_CORE_READ(task, group_leader);
	struct pid *pid = BPF_CORE_READ(leader, thread_pid);
	void *numbers = __builtin_preserve_access_index(&pid->numbers[0]);
	u32 size = bpf_core_type_size(struct upid);

	o->start = BPF_CORE_READ(leader, start_boottime);
	o->pid = o->pad = 0;
	bpf_get_current_comm(o->comm, sizeof(o->comm));

	u32 level = BPF_CORE_READ(pid, level);
	for (u32 i = 0; i < MAX_PIDNS_DEPTH && i <= level; i++) {
		struct upid *u = numbers + i * size;
		if (BPF_CORE_READ(u, ns, ns.inum) == pidns_inum) {
			o->pid = BPF_CORE_READ(u, nr);
			break;
		}
	}
}

static __always_inline void report(struct origin *o, u32 what)
{
	struct problem p = {.start = o->start, .pid = o->pid, .what = what};
	if (bpf_map_lookup_elem(&problems, &p) || !bpf_map_update_elem(&problems, &p, o->comm, BPF_ANY))
		return;
	// The table is full, so the failure can't be tied to a process.
	u32 zero = 0;
	u64 *n = bpf_map_lookup_elem(&lost, &zero);
	if (n)
		(*n)++;
}

static __always_inline void report_current(u32 what)
{
	struct origin o;
	identify(&o);
	report(&o, what);
}

static __always_inline void fill(struct header *h, u32 kind, u64 conn)
{
	identify(&h->from);
	h->conn = conn;
	h->kind = kind;
	h->offset = h->len = h->truncated = 0;
	__builtin_memset(h->name, 0, sizeof(h->name));
}

// Containers that share an image layer have different files but one inode
// underneath, so each file's probe fires for every one of them. All the probes of
// one call see the same stack and arguments, a moment apart, with different cookies.
static __always_inline int is_duplicate(struct regs *ctx, u64 conn, u64 buf, u64 len)
{
	u64 thread = bpf_get_current_pid_tgid();
	struct last_write now = {
		.sp = ctx->sp, .conn = conn, .buf = buf, .len = len,
		.cookie = bpf_get_attach_cookie(ctx), .time = bpf_ktime_get_ns(),
	};
	struct last_write *last = bpf_map_lookup_elem(&last_writes, &thread);
	if (last && last->sp == now.sp && last->conn == conn && last->buf == buf && last->len == len &&
	    last->cookie != now.cookie && now.time - last->time < DUPLICATE_NS)
		return 1;
	bpf_map_update_elem(&last_writes, &thread, &now, BPF_ANY);
	return 0;
}

static __always_inline struct session session_of(u64 conn)
{
	return (struct session){.conn = conn, .tgid = bpf_get_current_pid_tgid() >> 32};
}

static __always_inline int is_server(u64 conn)
{
	struct session s = session_of(conn);
	return bpf_map_lookup_elem(&servers, &s) != 0;
}

static __always_inline int capture(u32 kind, u64 conn, u64 buf, u64 len, const char *name)
{
	for (u32 i = 0; i < MAX_CHUNKS; i++) {
		u64 offset = i * CHUNK;
		if (offset >= len)
			break;
		struct write_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (!e) {
			report_current(PROBLEM_DROPPED);
			break;
		}
		fill(&e->h, kind, conn);
		u64 n = len - offset;
		if (n > CHUNK)
			n = CHUNK;
		if (bpf_probe_read_user(e->data, n, (void *)(buf + offset))) {
			bpf_ringbuf_discard(e, 0);
			report_current(PROBLEM_READ_FAILED);
			break;
		}
		if (name)
			__builtin_memcpy(e->h.name, name, sizeof(e->h.name));
		e->h.offset = offset;
		e->h.len = n;
		e->h.truncated = i == MAX_CHUNKS - 1 && len > MAX_CHUNKS * CHUNK;
		bpf_ringbuf_submit(e, 0);
	}
	return 0;
}

static __always_inline int write_call(struct regs *ctx, u32 kind, u64 conn, u64 buf, u64 len)
{
	if (len == 0 || is_server(conn) || is_duplicate(ctx, conn, buf, len))
		return 0;
	return capture(kind, conn, buf, len, 0);
}

static __always_inline int new_client(struct regs *ctx, u64 conn)
{
	struct session s = session_of(conn);
	bpf_map_delete_elem(&servers, &s);
	if (is_duplicate(ctx, conn, 0, 0))
		return 0;
	struct header *h = bpf_ringbuf_reserve(&events, sizeof(*h), 0);
	if (!h) {
		report_current(PROBLEM_DROPPED);
		return 0;
	}
	fill(h, KIND_CLIENT, conn);
	bpf_ringbuf_submit(h, 0);
	return 0;
}

static __always_inline int new_server(u64 conn)
{
	struct session s = session_of(conn);
	u8 yes = 1;
	bpf_map_update_elem(&servers, &s, &yes, BPF_ANY);
	return 0;
}

// Every OpenSSL client session passes through here, because SSL_connect calls it too.
SEC("uprobe/SSL_set_connect_state")
int ssl_client(struct regs *ctx)
{
	return new_client(ctx, ARG1(ctx));
}

SEC("uprobe/SSL_set_accept_state")
int ssl_server(struct regs *ctx)
{
	return new_server(ARG1(ctx));
}

SEC("uprobe/go_client_handshake")
int go_client(struct regs *ctx)
{
	return new_client(ctx, GO1(ctx));
}

SEC("uprobe/go_server_handshake")
int go_server(struct regs *ctx)
{
	return new_server(GO1(ctx));
}

SEC("uprobe/go_tls_write")
int go_write(struct regs *ctx)
{
	return write_call(ctx, KIND_GO_WRITE, GO1(ctx), GO2(ctx), GO3(ctx));
}

// The first 8 bytes of a header name as an integer. BPF has no memcmp to call.
#define NAME8(a, b, c, d, e, f, g, h) \
	((u64)(a) | (u64)(b) << 8 | (u64)(c) << 16 | (u64)(d) << 24 | \
	 (u64)(e) << 32 | (u64)(f) << 40 | (u64)(g) << 48 | (u64)(h) << 56)

#define ROTATE(x, n) ((x) << (n) | (x) >> (64 - (n)))
#define SIP_ROUND \
	do { \
		v0 += v1; v1 = ROTATE(v1, 13) ^ v0; v0 = ROTATE(v0, 32); \
		v2 += v3; v3 = ROTATE(v3, 16) ^ v2; \
		v0 += v3; v3 = ROTATE(v3, 21) ^ v0; \
		v2 += v1; v1 = ROTATE(v1, 17) ^ v2; v2 = ROTATE(v2, 32); \
	} while (0)

// The functions below are not static, so that the verifier checks each once.
// They read into the stack because, unlike a map, nobody can dump it.

// siphash returns the SipHash-2-4 of user memory, or 0 if it can't be read.
__attribute__((noinline)) u64 siphash(u64 from, u32 len)
{
	u64 v0 = sip_key[0] ^ 0x736f6d6570736575, v1 = sip_key[1] ^ 0x646f72616e646f6d;
	u64 v2 = sip_key[0] ^ 0x6c7967656e657261, v3 = sip_key[1] ^ 0x7465646279746573;
	if (len > MAX_HASHED)
		return 0;
	for (u32 at = 0; at <= MAX_HASHED && at <= len; at += 8) {
		u64 m = 0, n = len - at;
		if (n >= 8) {
			if (bpf_probe_read_user(&m, 8, (void *)(from + at)))
				return 0;
		} else {
			asm volatile("" : "+r"(n));
			if (bpf_probe_read_user(&m, n & 7, (void *)(from + at)))
				return 0;
			m |= (u64)len << 56;
		}
		v3 ^= m;
		SIP_ROUND;
		SIP_ROUND;
		v0 ^= m;
	}
	v2 ^= 0xff;
	SIP_ROUND;
	SIP_ROUND;
	SIP_ROUND;
	SIP_ROUND;
	return v0 ^ v1 ^ v2 ^ v3;
}

// ends_form tells whether the first len bytes of a value end with a form of the key.
__attribute__((noinline)) int ends_form(u64 value, u64 len)
{
	for (u32 i = 0; i < MAX_FORMS && i < form_count; i++) {
		u32 n = forms[i].len;
		if (len < n)
			continue;
		u64 hash = siphash(value + len - n, n);
		if (!hash || hash == forms[i].hash) // if unreadable, capture fails too and reports it
			return 1;
	}
	return 0;
}

enum { ABSENT, FOUND, UNREADABLE };

// search_block looks in one block of a value, and in the start of the next, for
// where a form ends.
__attribute__((noinline)) int search_block(u64 value, u64 offset, u64 len)
{
	u8 b[BLOCK + WINDOW] = {};
	u64 h = 0;
	len -= offset;
	if (len > BLOCK + WINDOW - 1)
		len = BLOCK + WINDOW - 1;
	if (bpf_probe_read_user(b, len, (void *)(value + offset)))
		return UNREADABLE;
	for (u32 i = 0; i < BLOCK + WINDOW - 1 && i < len; i++) {
		h = h * multiplier + b[i];
		if (i >= WINDOW)
			h -= b[i - WINDOW] * leaving;
		if (i >= WINDOW - 1 && windows[h >> 54] >> (h >> 48 & 63) & 1 && ends_form(value, offset + i + 1))
			return FOUND;
	}
	return ABSENT;
}

__attribute__((noinline)) int search(u64 value, u64 len)
{
	for (u32 offset = 0; offset < MAX_SEARCHED && offset + WINDOW <= len; offset += BLOCK) {
		// The block's length is worked out there, because a branch here would make
		// the verifier follow every combination of blocks.
		int result = search_block(value, offset, len);
		if (result != ABSENT)
			return result;
	}
	return ABSENT;
}

static __always_inline int is_method(u64 start)
{
	return start == NAME8(':', 'm', 'e', 't', 'h', 'o', 'd', 0);
}

static __always_inline int is_authority(u64 start)
{
	return start == NAME8(':', 'a', 'u', 't', 'h', 'o', 'r', 'i');
}

// field captures a header of a request if its value contains a form of the key.
// Of the others it passes on only :authority, and that there was a :method.
static __always_inline int field(u32 kind, u64 conn, const char *name, u64 value, u64 len)
{
	u64 start = *(u64 *)name;
	if (is_method(start)) {
		len = 0;
	} else if (!is_authority(start)) {
		u64 searched = len > MAX_SEARCHED ? MAX_SEARCHED : len;
		int result = search(value, searched);
		if (result == UNREADABLE)
			report_current(PROBLEM_READ_FAILED);
		else if (result == ABSENT && len > MAX_SEARCHED)
			report_current(PROBLEM_TRUNCATED);
		if (result != FOUND)
			return 0;
	}
	if (len > SMALL)
		return capture(kind, conn, value, len, name);
	struct small_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		report_current(PROBLEM_DROPPED);
		return 0;
	}
	fill(&e->h, kind, conn);
	asm volatile("" : "+r"(len)); // keeps the next check, which the verifier needs
	if (len > SMALL)
		len = SMALL;
	if (bpf_probe_read_user(e->data, len, (void *)value)) {
		bpf_ringbuf_discard(e, 0);
		report_current(PROBLEM_READ_FAILED);
		return 0;
	}
	__builtin_memcpy(e->h.name, name, sizeof(e->h.name));
	e->h.len = len;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// read_name copies the start of a header name. Failures are reported.
static __always_inline int read_name(char *name, u64 from, u64 len)
{
	if (len > 16)
		len = 16;
	if (len && bpf_probe_read_user(name, len, (void *)from)) {
		report_current(PROBLEM_READ_FAILED);
		return -1;
	}
	return 0;
}

// WriteField sees each header in full, even when HPACK then sends only a reference to its table.
SEC("uprobe/go_write_field")
int go_write_field(struct regs *ctx)
{
	u64 encoder = GO1(ctx), value = GO4(ctx), len = GO5(ctx);
	char name[16] __attribute__((aligned(8))) = {};
	if (read_name(name, GO2(ctx), GO3(ctx)))
		return 0;
	// The first header tells which side this encoder is on. Its address may have
	// belonged to the other side before. Clients in Go begin with :authority.
	u64 start = *(u64 *)name;
	if (start == NAME8(':', 's', 't', 'a', 't', 'u', 's', 0))
		return new_server(encoder);
	if (is_method(start) || is_authority(start)) {
		struct session s = session_of(encoder);
		bpf_map_delete_elem(&servers, &s);
	}
	if (is_server(encoder) || is_duplicate(ctx, encoder, value, len))
		return 0;
	return field(KIND_FIELD, encoder, name, value, len);
}

__attribute__((noinline)) int nghttp2_header(u64 session, u64 from)
{
	struct nghttp2_nv nv;
	char name[16] __attribute__((aligned(8))) = {};
	if (bpf_probe_read_user(&nv, sizeof(nv), (void *)from)) {
		report_current(PROBLEM_READ_FAILED);
		return 0;
	}
	if (read_name(name, nv.name, nv.name_len))
		return 0;
	return field(KIND_NGHTTP2, session, name, nv.value, nv.value_len);
}

// Only clients submit requests. Both versions of the function take the headers in the same place.
SEC("uprobe/nghttp2_submit_request")
int nghttp2_request(struct regs *ctx)
{
	u64 session = ARG1(ctx), headers = ARG3(ctx), n = ARG4(ctx);
	if (is_duplicate(ctx, session, headers, n))
		return 0;
	for (u32 i = 0; i < MAX_HEADERS && i < n; i++)
		nghttp2_header(session, headers + i * sizeof(struct nghttp2_nv));
	if (n > MAX_HEADERS)
		report_current(PROBLEM_TRUNCATED);
	return 0;
}

SEC("uprobe/SSL_write")
int ssl_write(struct regs *ctx)
{
	int len = (int)ARG3(ctx);
	return len > 0 ? write_call(ctx, KIND_WRITE, ARG1(ctx), ARG2(ctx), len) : 0;
}

SEC("uprobe/SSL_write_ex")
int ssl_write_ex(struct regs *ctx)
{
	return write_call(ctx, KIND_WRITE, ARG1(ctx), ARG2(ctx), ARG3(ctx));
}

SEC("raw_tracepoint/sched_process_exec")
int process_exec(void *ctx)
{
	struct header *h = bpf_ringbuf_reserve(&events, sizeof(*h), 0);
	if (!h)
		return 0; // the periodic rescan finds the process
	fill(h, KIND_EXEC, 0);
	bpf_ringbuf_submit(h, 0);
	return 0;
}

static __always_inline int is_loopback(const u8 *ip)
{
	const u32 *w = (const void *)ip;
	if (w[0] || w[1])
		return 0;
	return w[2] ? w[2] == __builtin_bswap32(0xffff) && ip[12] == 127 : w[3] == __builtin_bswap32(1);
}

static __always_inline void remote_ip(struct sock *sk, u8 *ip)
{
	if (BPF_CORE_READ(sk, __sk_common.skc_family) == AF_INET6) {
		BPF_CORE_READ_INTO((struct in6_addr *)ip, sk, __sk_common.skc_v6_daddr);
		return;
	}
	u32 *w = (void *)ip;
	w[0] = w[1] = 0;
	w[2] = __builtin_bswap32(0xffff);
	w[3] = BPF_CORE_READ(sk, __sk_common.skc_daddr);
}

// A connection starts in the process that opens it, but completes in whatever
// context the reply arrives, so the process is remembered in between.
SEC("raw_tracepoint/inet_sock_set_state")
int socket_state(struct bpf_raw_tracepoint_args *ctx)
{
	struct sock *sk = (void *)ctx->args[0];
	u64 key = ctx->args[0];
	int state = (int)ctx->args[2];

	if (state == TCP_SYN_SENT) {
		u8 ip[16] __attribute__((aligned(8)));
		remote_ip(sk, ip);
		if (is_loopback(ip))
			return 0;
		struct origin o;
		identify(&o);
		bpf_map_update_elem(&connecting, &key, &o, BPF_ANY);
		return 0;
	}
	if (state != TCP_ESTABLISHED && state != TCP_CLOSE)
		return 0;
	struct origin *o = bpf_map_lookup_elem(&connecting, &key);
	if (!o)
		return 0;
	if (state == TCP_ESTABLISHED) {
		struct connect_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (e) {
			__builtin_memset(e, 0, sizeof(*e));
			e->h.from = *o;
			e->h.kind = KIND_CONNECT;
			remote_ip(sk, e->remote);
			e->remote_port = __builtin_bswap16(BPF_CORE_READ(sk, __sk_common.skc_dport));
			e->local_port = BPF_CORE_READ(sk, __sk_common.skc_num);
			bpf_ringbuf_submit(e, 0);
		} else {
			report(o, PROBLEM_DROPPED);
		}
	}
	bpf_map_delete_elem(&connecting, &key);
	return 0;
}

// QUIC is recognised by its port. The address is in the message, unless the socket is connected.
static __always_inline int udp_send(struct regs *ctx)
{
	struct sock *sk = (void *)ARG1(ctx);
	struct msghdr *msg = (void *)ARG2(ctx);
	void *name = BPF_CORE_READ(msg, msg_name);
	u8 ip[16] __attribute__((aligned(8)));
	u16 port;

	if (!name) {
		port = BPF_CORE_READ(sk, __sk_common.skc_dport);
		if (port != HTTPS)
			return 0;
		remote_ip(sk, ip);
	} else {
		u16 to[14] = {}; // struct sockaddr_in6, or sockaddr_in at its start
		bpf_probe_read_kernel(to, 8, name);
		if (to[1] != HTTPS)
			return 0;
		if (to[0] == AF_INET6) {
			bpf_probe_read_kernel(ip, sizeof(ip), name + 8);
		} else {
			u32 *w = (void *)ip;
			w[0] = w[1] = 0;
			w[2] = __builtin_bswap32(0xffff);
			bpf_probe_read_kernel(&w[3], 4, name + 4);
		}
	}
	if (!is_loopback(ip))
		report_current(PROBLEM_QUIC);
	return 0;
}

SEC("kprobe/udp_sendmsg")
int udp4_send(struct regs *ctx)
{
	return udp_send(ctx);
}

SEC("kprobe/udpv6_sendmsg")
int udp6_send(struct regs *ctx)
{
	return udp_send(ctx);
}
