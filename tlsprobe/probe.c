//go:build ignore

// Entry probes on SSL_write and SSL_write_ex. Plaintext goes only to the ring buffer.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

typedef __u32 u32;
typedef __u64 u64;

char LICENSE[] SEC("license") = "GPL";

#define CHUNK 4096
#define MAX_CHUNKS 4
#define DUPLICATE_NS 1000000
#define MAX_PIDNS_DEPTH 8

enum { KIND_WRITE, KIND_EXEC };

// User-space registers. Written out so that no architecture's headers are needed.
#if defined(__TARGET_ARCH_x86)
struct regs {
	u64 r15, r14, r13, r12, bp, bx, r11, r10, r9, r8, ax, cx, dx, si, di, orig_ax, ip, cs, flags, sp, ss;
};
#define ARG1(r) ((r)->di)
#define ARG2(r) ((r)->si)
#define ARG3(r) ((r)->dx)
#elif defined(__TARGET_ARCH_arm64)
struct regs {
	u64 x[31], sp, pc, pstate;
};
#define ARG1(r) ((r)->x[0])
#define ARG2(r) ((r)->x[1])
#define ARG3(r) ((r)->x[2])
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
#pragma clang attribute pop

struct header {
	u32 kind;
	u32 pid; // in the namespace of the program that loaded this; 0 if not visible there
	u64 start; // ns after boot
	u64 conn;
	u32 offset;
	u32 len;
	u32 truncated;
	char comm[16];
	u32 pad;
};

struct write_event {
	struct header h;
	char data[CHUNK];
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

const volatile u32 pidns_inum;

static __always_inline void count_lost(void)
{
	u32 zero = 0;
	u64 *n = bpf_map_lookup_elem(&lost, &zero);
	if (n)
		(*n)++;
}

static __always_inline void fill(struct header *h, u32 kind)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	struct task_struct *leader = BPF_CORE_READ(task, group_leader);
	struct pid *pid = BPF_CORE_READ(leader, thread_pid);
	void *numbers = __builtin_preserve_access_index(&pid->numbers[0]);
	u32 size = bpf_core_type_size(struct upid);

	h->kind = kind;
	h->start = BPF_CORE_READ(leader, start_boottime);
	h->pid = 0;
	h->conn = 0;
	h->offset = h->len = h->truncated = h->pad = 0;
	bpf_get_current_comm(h->comm, sizeof(h->comm));

	u32 level = BPF_CORE_READ(pid, level);
	for (u32 i = 0; i < MAX_PIDNS_DEPTH && i <= level; i++) {
		struct upid *u = numbers + i * size;
		if (BPF_CORE_READ(u, ns, ns.inum) == pidns_inum) {
			h->pid = BPF_CORE_READ(u, nr);
			break;
		}
	}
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

static __always_inline int capture(struct regs *ctx, u64 conn, u64 buf, u64 len)
{
	if (len == 0 || is_duplicate(ctx, conn, buf, len))
		return 0;
	for (u32 i = 0; i < MAX_CHUNKS; i++) {
		u64 offset = i * CHUNK;
		if (offset >= len)
			break;
		struct write_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (!e) {
			count_lost();
			break;
		}
		fill(&e->h, KIND_WRITE);
		u64 n = len - offset;
		if (n > CHUNK)
			n = CHUNK;
		if (bpf_probe_read_user(e->data, n, (void *)(buf + offset))) {
			bpf_ringbuf_discard(e, 0);
			count_lost();
			break;
		}
		e->h.conn = conn;
		e->h.offset = offset;
		e->h.len = n;
		e->h.truncated = i == MAX_CHUNKS - 1 && len > MAX_CHUNKS * CHUNK;
		bpf_ringbuf_submit(e, 0);
	}
	return 0;
}

SEC("uprobe/SSL_write")
int ssl_write(struct regs *ctx)
{
	int len = (int)ARG3(ctx);
	return len > 0 ? capture(ctx, ARG1(ctx), ARG2(ctx), len) : 0;
}

SEC("uprobe/SSL_write_ex")
int ssl_write_ex(struct regs *ctx)
{
	return capture(ctx, ARG1(ctx), ARG2(ctx), ARG3(ctx));
}

SEC("raw_tracepoint/sched_process_exec")
int process_exec(void *ctx)
{
	struct header *h = bpf_ringbuf_reserve(&events, sizeof(*h), 0);
	if (!h)
		return 0; // the periodic rescan finds the process
	fill(h, KIND_EXEC);
	bpf_ringbuf_submit(h, 0);
	return 0;
}
