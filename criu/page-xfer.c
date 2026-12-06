#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/falloc.h>
#include <netinet/tcp.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <time.h>

#undef LOG_PREFIX
#define LOG_PREFIX "page-xfer: "

#include "types.h"
#include "cr_options.h"
#include "servicefd.h"
#include "image.h"
#include "page-xfer.h"
#include "page-pipe.h"
#include "util.h"
#include "protobuf.h"
#include "images/pagemap.pb-c.h"
#include "fcntl.h"
#include "pstree.h"
#include "parasite-syscall.h"
#include "rst_info.h"
#include "stats.h"
#include "tls.h"
#include "pagemap-block.h"
#include "compression.h"

static int page_server_sk = -1;

struct page_server_iov {
	u32 cmd;
	u64 nr_pages;
	u64 vaddr;
	u64 dst_id;
};

static void psi2iovec(struct page_server_iov *ps, struct iovec *iov)
{
	iov->iov_base = decode_pointer(ps->vaddr);
	iov->iov_len = ps->nr_pages * PAGE_SIZE;
}

#define PS_IOV_ADD    1
#define PS_IOV_HOLE   2
#define PS_IOV_OPEN   3
#define PS_IOV_OPEN2  4
#define PS_IOV_PARENT 5
#define PS_IOV_ADD_F  6
#define PS_IOV_GET    7
#define PS_IOV_ADD_F_COMPRESSED	      8
#define PS_IOV_ADD_F_COMPRESSED_BLOCK 9
#define PS_IOV_STREAMS_INIT	      10
#define PS_IOV_STREAMS_SYNC	      11
#define PS_IOV_ADD_F_COMPRESSED_DELTA 12

struct page_server_block_hdr {
	u32 pages_per_block;
	u32 nr_blocks;
} __packed;

#define PS_STREAM_MAGIC		      0x43525053U /* "CRPS" */
#define PS_STREAM_VERSION	      1U
#define PS_MAX_STREAMS		      64U
#define PS_REORDER_WINDOW	      64U
#define PS_DATA_SEQ_EOF		      UINT64_MAX
#define PS_FRAME_COMPRESSED_NONE      0U
#define PS_FRAME_COMPRESSED_LZ4	      1U
#define PS_FRAME_COMPRESSED_LZ4_DELTA 2U
#define PS_DATA_FRAME_MAX_PAYLOAD     (64UL << 20)
#define PS_WORKER_STACK_SIZE	      (256UL << 10)

struct ps_stream_hello {
	u32 magic;
	u32 version;
	u64 session_id;
	u32 stream_id;
	u32 flags;
} __packed;

struct ps_data_frame_hdr {
	u64 seq_no;
	u64 dst_id;
	u64 vaddr;
	u64 nr_pages;
	u32 flags;
	u32 pages_per_block;
	u32 nr_blocks;
	u32 compressed;
	u64 payload_bytes;
} __packed;

#define PS_IOV_CLOSE	   0x1023
#define PS_IOV_FORCE_CLOSE 0x1024

#define PS_CMD_BITS 16
#define PS_CMD_MASK ((1 << PS_CMD_BITS) - 1)

#define PS_TYPE_BITS 8
#define PS_TYPE_MASK ((1 << PS_TYPE_BITS) - 1)

#define PS_TYPE_PID   (1)
#define PS_TYPE_SHMEM (2)
/*
 * XXX: When adding new types here check decode_pm for legacy
 * numbers that can be met from older CRIUs
 */

static inline u64 encode_pm(int type, unsigned long id)
{
	if (type == CR_FD_PAGEMAP)
		type = PS_TYPE_PID;
	else if (type == CR_FD_SHMEM_PAGEMAP)
		type = PS_TYPE_SHMEM;
	else {
		BUG();
		return 0;
	}

	return ((u64)id) << PS_TYPE_BITS | type;
}

static int decode_pm(u64 dst_id, unsigned long *id)
{
	int type;

	/*
	 * Magic numbers below came from the older CRIU versions that
	 * erroneously used the changing CR_FD_* constants. The
	 * changes were made when we merged images together and moved
	 * the CR_FD_-s at the tail of the enum
	 */
	type = dst_id & PS_TYPE_MASK;
	switch (type) {
	case 10: /* 3.1 3.2 */
	case 11: /* 1.3 1.4 1.5 1.6 1.7 1.8 2.* 3.0 */
	case 16: /* 1.2 */
	case 17: /* 1.0 1.1 */
	case PS_TYPE_PID:
		*id = dst_id >> PS_TYPE_BITS;
		type = CR_FD_PAGEMAP;
		break;
	case 27: /* 1.3 */
	case 28: /* 1.4 1.5 */
	case 29: /* 1.6 1.7 */
	case 32: /* 1.2 1.8 */
	case 33: /* 1.0 1.1 3.1 3.2 */
	case 34: /* 2.* 3.0 */
	case PS_TYPE_SHMEM:
		*id = dst_id >> PS_TYPE_BITS;
		type = CR_FD_SHMEM_PAGEMAP;
		break;
	default:
		type = -1;
		break;
	}

	return type;
}

static inline u32 encode_ps_cmd(u32 cmd, u32 flags)
{
	return flags << PS_CMD_BITS | cmd;
}

static inline u32 decode_ps_cmd(u32 cmd)
{
	return cmd & PS_CMD_MASK;
}

static inline u32 decode_ps_flags(u32 cmd)
{
	return cmd >> PS_CMD_BITS;
}

static inline int __send(int sk, const void *buf, size_t sz, int fl)
{
	return opts.tls ? tls_send(buf, sz, fl) : send(sk, buf, sz, fl);
}

static inline int __recv(int sk, void *buf, size_t sz, int fl)
{
	return opts.tls ? tls_recv(buf, sz, fl) : recv(sk, buf, sz, fl);
}

static int send_full_flags(int sk, const void *buf, size_t size, int flags,
			   const char *what)
{
	size_t done = 0;

	while (done < size) {
		ssize_t ret = __send(sk, (const char *)buf + done, size - done, flags);

		if (ret < 0) {
			if (errno == EINTR)
				continue;
			pr_perror("Can't send %s", what);
			return -1;
		}
		if (ret == 0) {
			pr_err("Unexpected EOF sending %s\n", what);
			return -1;
		}
		done += ret;
	}
	return 0;
}

static int send_full(int sk, const void *buf, size_t size, const char *what)
{
	return send_full_flags(sk, buf, size, 0, what);
}

/* Return 0 for EOF before the frame, the number of bytes read, or -1 on error. */
static ssize_t recv_full_or_eof(int sk, void *buf, size_t size, const char *what)
{
	size_t done = 0;

	while (done < size) {
		ssize_t ret = __recv(sk, (char *)buf + done, size - done, MSG_WAITALL);

		if (ret < 0) {
			if (errno == EINTR)
				continue;
			pr_perror("Can't read %s", what);
			return -1;
		}
		if (ret == 0) {
			if (done == 0)
				return 0;
			pr_err("Unexpected EOF reading %s\n", what);
			return -1;
		}
		done += ret;
	}
	return done;
}

static int recv_full(int sk, void *buf, size_t size, const char *what)
{
	ssize_t ret = recv_full_or_eof(sk, buf, size, what);

	if (ret == 0) {
		pr_err("Unexpected EOF reading %s\n", what);
		return -1;
	}
	return ret < 0 ? -1 : 0;
}

static inline int send_psi_flags(int sk, struct page_server_iov *pi, int flags)
{
	return send_full_flags(sk, pi, sizeof(*pi), flags, "page-server command");
}

static inline int send_psi(int sk, struct page_server_iov *pi)
{
	return send_psi_flags(sk, pi, 0);
}

static int stream_send_full(int sk, struct tls_conn *tls, const void *buf, size_t size, const char *what)
{
	size_t done = 0;

	while (done < size) {
		ssize_t ret = tls ? tls_conn_send(tls, (const char *)buf + done, size - done) :
				    send(sk, (const char *)buf + done, size - done, MSG_NOSIGNAL);

		if (ret < 0) {
			if (errno == EINTR)
				continue;
			pr_perror("Can't send %s on data stream", what);
			return -1;
		}
		if (ret == 0) {
			pr_err("Unexpected EOF sending %s on data stream\n", what);
			return -1;
		}
		done += ret;
	}
	return 0;
}

static ssize_t stream_recv_full_or_eof(int sk, struct tls_conn *tls, void *buf, size_t size, const char *what)
{
	size_t done = 0;

	while (done < size) {
		ssize_t ret = tls ? tls_conn_recv(tls, (char *)buf + done, size - done) :
				    recv(sk, (char *)buf + done, size - done, MSG_WAITALL);

		if (ret < 0) {
			if (errno == EINTR)
				continue;
			pr_perror("Can't read %s on data stream", what);
			return -1;
		}
		if (ret == 0) {
			if (done == 0)
				return 0;
			pr_err("Unexpected EOF reading %s on data stream\n", what);
			return -1;
		}
		done += ret;
	}
	return done;
}

static int stream_recv_full(int sk, struct tls_conn *tls, void *buf, size_t size, const char *what)
{
	ssize_t ret = stream_recv_full_or_eof(sk, tls, buf, size, what);

	if (ret == 0) {
		pr_err("Unexpected EOF reading %s on data stream\n", what);
		return -1;
	}
	return ret < 0 ? -1 : 0;
}

static int ps_spawn_worker(pthread_t *tid, void *(*fn)(void *), void *arg)
{
	pthread_attr_t attr;
	sigset_t block_all, saved_mask;
	int ret;

	ret = pthread_attr_init(&attr);
	if (ret) {
		pr_err("Unable to init page-server worker attr: %s\n", strerror(ret));
		return -1;
	}
	ret = pthread_attr_setstacksize(&attr, PS_WORKER_STACK_SIZE);
	if (ret) {
		pr_err("Unable to set page-server worker stack size: %s\n", strerror(ret));
		pthread_attr_destroy(&attr);
		return -1;
	}

	sigfillset(&block_all);
	pthread_sigmask(SIG_SETMASK, &block_all, &saved_mask);
	ret = pthread_create(tid, &attr, fn, arg);
	pthread_sigmask(SIG_SETMASK, &saved_mask, NULL);
	pthread_attr_destroy(&attr);

	if (ret) {
		pr_err("Unable to create page-server worker thread: %s\n", strerror(ret));
		return -1;
	}
	return 0;
}

static void tcp_cork(int sk, bool on)
{
	int val = on ? 1 : 0;
	if (setsockopt(sk, SOL_TCP, TCP_CORK, &val, sizeof(val)))
		pr_pwarn("Unable to set TCP_CORK=%d", val);
}

static void tcp_nodelay(int sk, bool on)
{
	int val = on ? 1 : 0;
	if (setsockopt(sk, SOL_TCP, TCP_NODELAY, &val, sizeof(val)))
		pr_pwarn("Unable to set TCP_NODELAY=%d", val);
}

static int write_fd_full(int fd, const void *buf, size_t size);
static int read_pipe_full(int fd, void *buf, size_t count);

static inline unsigned int ps_compress_block_pages(void)
{
	return opts.compress_block_size ? opts.compress_block_size / PAGE_SIZE : 1;
}

/* page-server xfer */
static int write_pages_to_server(struct page_xfer *xfer, int p, unsigned long len)
{
	ssize_t ret, left = len;

	if (opts.tls) {
		pr_debug("Sending %lx bytes\n", len);

		if (tls_send_data_from_fd(p, len))
			return -1;
	} else {
		pr_debug("Splicing %lx bytes into socket\n", len);

		while (left > 0) {
			ret = splice(p, NULL, xfer->sk, NULL, left, SPLICE_F_MOVE);
			if (ret < 0) {
				pr_perror("Can't write pages to socket");
				return -1;
			}

			pr_debug("\tSpliced: %lx bytes sent\n", (unsigned long)ret);
			left -= ret;
		}
	}

	return 0;
}

#define COMPRESS_BATCH_MAX_BYTES (8UL << 20)

static bool delta_bitmap_has_any(const uint8_t *bitmap, size_t len)
{
	size_t i;

	if (!bitmap)
		return false;
	for (i = 0; i < len; i++) {
		if (bitmap[i])
			return true;
	}
	return false;
}

static int validate_delta_bitmap(const uint8_t *bitmap, size_t len, size_t nr_blocks)
{
	size_t expected_len = block_delta_bitmap_bytes(nr_blocks);
	unsigned int rem = nr_blocks % 8;

	if (len != expected_len) {
		pr_err("Invalid delta_bitmap length %zu (expected %zu)\n", len, expected_len);
		return -1;
	}
	if (rem && len > 0) {
		uint8_t mask = (uint8_t)((1U << rem) - 1);

		if (bitmap[len - 1] & ~mask) {
			pr_err("Non-zero padding bits in delta_bitmap\n");
			return -1;
		}
	}
	return 0;
}

/*
 * Try to read @nr_pages contiguous pages starting at @vaddr from @parent into @buf.
 * Returns 1 if all pages were read, 0 if any page is absent from @parent, or -1 on error.
 */
static int read_parent_pages_if_available(struct page_read *parent, unsigned long vaddr,
					  unsigned long nr_pages, char *buf)
{
	unsigned long done = 0;

	if (!parent)
		return 0;

	while (done < nr_pages) {
		unsigned long cur_vaddr = vaddr + done * PAGE_SIZE;
		unsigned long p_nr;
		int ret;

		ret = parent->seek_pagemap(parent, cur_vaddr);
		if (ret < 0)
			return -1;
		if (ret == 0 || !parent->pe)
			return 0;

		p_nr = parent->pe->nr_pages - (cur_vaddr - parent->pe->vaddr) / PAGE_SIZE;
		if (p_nr > nr_pages - done)
			p_nr = nr_pages - done;

		ret = parent->read_pages(parent, cur_vaddr, p_nr, buf + done * PAGE_SIZE, PR_ASAP);
		if (ret < 0)
			return -1;
		done += p_nr;
	}

	return 1;
}

/*
 * Read up to @batch_blocks blocks from pipe @p into @src_buf, compress them in
 * parallel via xfer->comp_pool, and write results into @jobs[0..batch_blocks-1].
 * When @parent_buf is non-NULL, reads matching parent pages per block so jobs
 * can apply parent-relative XOR + LZ4 delta compression.
 */
static int compress_pipe_batch(struct page_xfer *xfer, int p,
			       unsigned int block_pages,
			       unsigned long pages_remaining,
			       size_t max_batch_blocks,
			       int acceleration,
			       char *src_buf,
			       char *parent_buf,
			       unsigned long base_vaddr,
			       char *dst_buf,
			       size_t dst_stride,
			       struct compress_job *jobs,
			       size_t *out_nr_jobs,
			       unsigned long *out_pages)
{
	size_t nr_jobs = 0;
	size_t src_off = 0;
	unsigned long pages_batch = 0;

	while (pages_batch < pages_remaining && nr_jobs < max_batch_blocks) {
		unsigned long left = pages_remaining - pages_batch;
		unsigned int cur_pages = left < block_pages ? (unsigned int)left : block_pages;
		size_t block_bytes = (size_t)cur_pages * PAGE_SIZE;
		struct compress_job *job = &jobs[nr_jobs];

		if (read_pipe_full(p, src_buf + src_off, block_bytes))
			return -1;

		job->src = src_buf + src_off;
		job->parent_src = NULL;
		if (parent_buf && xfer->parent && !xfer->force_raw) {
			unsigned long cur_vaddr = base_vaddr + pages_batch * PAGE_SIZE;
			int pret = read_parent_pages_if_available(xfer->parent, cur_vaddr, cur_pages,
								  parent_buf + src_off);
			if (pret < 0)
				return -1;
			if (pret == 1)
				job->parent_src = parent_buf + src_off;
		}
		job->dst = dst_buf + nr_jobs * dst_stride;
		job->dst_cap = dst_stride;
		job->pages = cur_pages;
		job->acceleration = acceleration;
		job->force_raw = xfer->force_raw;
		job->used_delta = false;
		job->block_index = (int)nr_jobs;
		job->compressed_size = -1;

		src_off += block_bytes;
		pages_batch += cur_pages;
		nr_jobs++;
	}

	if (compress_jobs_parallel_pool(&xfer->comp_pool, jobs, nr_jobs, src_off, opts.compress_threads))
		return -1;

	*out_nr_jobs = nr_jobs;
	*out_pages = pages_batch;
	return 0;
}

/*
 * Compress pages/blocks in bounded parallel batches and send them over the
 * network. When @send_hdr is true (PS_IOV_ADD_F_COMPRESSED_BLOCK), sends a
 * page_server_block_hdr first; otherwise uses legacy PS_IOV_ADD_F_COMPRESSED.
 * Within each batch, all [uint32_t cs][payload] entries are compacted into one
 * buffer and transmitted in a single send_full() call.
 */
static int write_pages_to_server_compressed_common(struct page_xfer *xfer, int p, unsigned long len,
						   unsigned int block_pages, bool send_hdr)
{
	unsigned long nr_pages, nr_blocks;
	unsigned long pages_done = 0;
	int acceleration = LZ4_DEFAULT_ACCELERATION;
	size_t block_bytes_max, cap, max_batch_blocks;
	char *src_buf = NULL, *dst_buf = NULL, *wire_buf = NULL;
	struct compress_job *jobs = NULL;
	int rc = -1;

	if (len % PAGE_SIZE) {
		pr_err("Unaligned compressed transfer length %lu\n", len);
		return -1;
	}
	if (block_pages == 0 || block_pages > MAX_BLOCK_PAGES) {
		pr_err("Invalid page-server block_pages %u\n", block_pages);
		return -1;
	}

	nr_pages = len / PAGE_SIZE;
	nr_blocks = block_nr_blocks(nr_pages, block_pages);
	if (send_hdr && (uint64_t)nr_blocks > UINT32_MAX) {
		pr_err("Too many compressed blocks for page-server transfer: %lu\n", nr_blocks);
		return -1;
	}

	if (opts.compress_acceleration)
		acceleration = opts.compress_acceleration;

	if (send_hdr) {
		struct page_server_block_hdr hdr = {
			.pages_per_block = block_pages,
			.nr_blocks = (u32)nr_blocks,
		};

		if (send_full(xfer->sk, &hdr, sizeof(hdr), "compressed block header"))
			return -1;
	}

	block_bytes_max = (size_t)block_pages * PAGE_SIZE;
	cap = BLOCK_COMPRESSED_SIZE_BOUND(block_pages);
	max_batch_blocks = COMPRESS_BATCH_MAX_BYTES / block_bytes_max;
	if (!max_batch_blocks)
		max_batch_blocks = 1;
	if (max_batch_blocks > nr_blocks)
		max_batch_blocks = nr_blocks;

	src_buf = xmalloc(max_batch_blocks * block_bytes_max);
	dst_buf = xmalloc(max_batch_blocks * cap);
	wire_buf = xmalloc(max_batch_blocks * (sizeof(uint32_t) + block_bytes_max));
	jobs = xmalloc(max_batch_blocks * sizeof(*jobs));
	if (!src_buf || !dst_buf || !wire_buf || !jobs)
		goto out;

	while (pages_done < nr_pages) {
		size_t batch_jobs = 0, wire_len = 0, i;
		unsigned long batch_pages = 0;

		if (compress_pipe_batch(xfer, p, block_pages, nr_pages - pages_done, max_batch_blocks,
					acceleration, src_buf, NULL, 0, dst_buf, cap, jobs,
					&batch_jobs, &batch_pages))
			goto out;

		for (i = 0; i < batch_jobs; i++) {
			uint32_t cs = (uint32_t)jobs[i].compressed_size;

			memcpy(wire_buf + wire_len, &cs, sizeof(cs));
			wire_len += sizeof(cs);
			if (cs > 0) {
				memcpy(wire_buf + wire_len, jobs[i].dst, cs);
				wire_len += cs;
			}
		}

		if (send_full(xfer->sk, wire_buf, wire_len, "compressed batch"))
			goto out;

		pages_done += batch_pages;
	}

	rc = 0;
out:
	xfree(jobs);
	xfree(wire_buf);
	xfree(dst_buf);
	xfree(src_buf);
	return rc;
}

static int write_pages_to_server_compressed(struct page_xfer *xfer, int p, unsigned long len)
{
	return write_pages_to_server_compressed_common(xfer, p, len, 1, false);
}

static int write_pages_to_server_compressed_block(struct page_xfer *xfer, int p, unsigned long len)
{
	return write_pages_to_server_compressed_common(xfer, p, len, ps_compress_block_pages(), true);
}

static int write_pagemap_to_server(struct page_xfer *xfer, struct iovec *iov, u32 flags)
{
	u32 ps_cmd = PS_IOV_ADD_F;

	if (opts.compress_mode) {
		ps_cmd = ps_compress_block_pages() > 1 ? PS_IOV_ADD_F_COMPRESSED_BLOCK : PS_IOV_ADD_F_COMPRESSED;
	}

	{
		struct page_server_iov pi = {
			.cmd = encode_ps_cmd(ps_cmd, flags),
			.nr_pages = iov->iov_len / PAGE_SIZE,
			.vaddr = encode_pointer(iov->iov_base),
			.dst_id = xfer->dst_id,
		};

		return send_psi(xfer->sk, &pi);
	}
}

/* Client-side multi-stream page-server TX pipeline */
struct ps_tx_job {
	u64 seq_no;
	u64 dst_id;
	u64 vaddr;
	u64 nr_pages;
	u32 flags;
	bool force_raw;
	char *raw_buf;
};

struct ps_tx_stream {
	int sk;
	struct tls_conn *tls;
	pthread_t tid;
	bool started;
	unsigned int id;
};

struct ps_tx_state {
	bool active;
	unsigned int nr_streams;
	struct ps_tx_stream streams[PS_MAX_STREAMS];

	pthread_mutex_t lock;
	pthread_cond_t cond_not_empty;
	pthread_cond_t cond_not_full;
	pthread_cond_t cond_drained;

	struct ps_tx_job *queue;
	size_t q_cap;
	size_t q_head;
	size_t q_tail;
	size_t q_count;
	size_t in_flight;

	u64 next_seq;
	u64 synced_seq;
	bool closing;
	bool failed;
};

static struct ps_tx_state ps_tx;

static int ps_tx_send_job(struct ps_tx_stream *st, const struct ps_tx_job *job)
{
	struct ps_data_frame_hdr hdr;
	char *wire_buf = NULL;
	char *comp_buf = NULL;
	int rc = -1;

	memset(&hdr, 0, sizeof(hdr));
	hdr.seq_no = job->seq_no;
	hdr.dst_id = job->dst_id;
	hdr.vaddr = job->vaddr;
	hdr.nr_pages = job->nr_pages;
	hdr.flags = job->flags;

	if (!opts.compress_mode) {
		hdr.compressed = PS_FRAME_COMPRESSED_NONE;
		hdr.payload_bytes = job->nr_pages * PAGE_SIZE;

		if (stream_send_full(st->sk, st->tls, &hdr, sizeof(hdr), "data frame header"))
			return -1;
		if (stream_send_full(st->sk, st->tls, job->raw_buf, hdr.payload_bytes, "data frame raw payload"))
			return -1;
		return 0;
	}

	{
		unsigned int block_pages = ps_compress_block_pages();
		unsigned long nr_blocks = block_nr_blocks(job->nr_pages, block_pages);
		int acceleration = opts.compress_acceleration ? (int)opts.compress_acceleration :
								LZ4_DEFAULT_ACCELERATION;
		size_t cap = BLOCK_COMPRESSED_SIZE_BOUND(block_pages);
		size_t sizes_bytes = nr_blocks * sizeof(uint32_t);
		size_t max_payload = sizes_bytes + (size_t)job->nr_pages * PAGE_SIZE;
		size_t data_off = sizes_bytes;
		uint32_t *block_sizes;
		unsigned long b;

		if ((uint64_t)nr_blocks > UINT32_MAX || max_payload > PS_DATA_FRAME_MAX_PAYLOAD) {
			pr_err("Compressed multi-stream frame too large (%lu blocks)\n", nr_blocks);
			return -1;
		}

		wire_buf = xmalloc(max_payload);
		comp_buf = xmalloc(cap);
		if (!wire_buf || !comp_buf)
			goto out;

		block_sizes = (uint32_t *)wire_buf;

		for (b = 0; b < nr_blocks; b++) {
			unsigned long pages_done = b * block_pages;
			unsigned long pages_left = job->nr_pages - pages_done;
			unsigned int cur_pages = pages_left < block_pages ? (unsigned int)pages_left : block_pages;
			size_t block_bytes = (size_t)cur_pages * PAGE_SIZE;
			const char *src = job->raw_buf + pages_done * PAGE_SIZE;
			int cs;

			if (job->force_raw) {
				unsigned int p;

				for (p = 0; p < cur_pages; p++) {
					if (!page_is_all_zero(src + (size_t)p * PAGE_SIZE))
						break;
				}
				if (p == cur_pages) {
					cs = 0;
				} else {
					memcpy(wire_buf + data_off, src, block_bytes);
					cs = (int)block_bytes;
				}
			} else {
				cs = compress_block(src, cur_pages, comp_buf, cap, acceleration);
				if (cs < 0)
					goto out;
				if (cs > 0)
					memcpy(wire_buf + data_off, comp_buf, (size_t)cs);
			}

			block_sizes[b] = (uint32_t)cs;
			data_off += (size_t)cs;
		}

		hdr.compressed = PS_FRAME_COMPRESSED_LZ4;
		hdr.pages_per_block = block_pages;
		hdr.nr_blocks = (u32)nr_blocks;
		hdr.payload_bytes = data_off;

		if (stream_send_full(st->sk, st->tls, &hdr, sizeof(hdr), "compressed data frame header"))
			goto out;
		if (stream_send_full(st->sk, st->tls, wire_buf, data_off, "compressed data frame payload"))
			goto out;
		rc = 0;
	}

out:
	xfree(comp_buf);
	xfree(wire_buf);
	return rc;
}

static void *ps_tx_worker(void *arg)
{
	struct ps_tx_stream *st = arg;

	for (;;) {
		struct ps_tx_job job;
		bool send_eof = false;

		pthread_mutex_lock(&ps_tx.lock);
		while (ps_tx.q_count == 0 && !ps_tx.closing && !ps_tx.failed)
			pthread_cond_wait(&ps_tx.cond_not_empty, &ps_tx.lock);

		if (ps_tx.failed) {
			pthread_mutex_unlock(&ps_tx.lock);
			break;
		}
		if (ps_tx.q_count == 0 && ps_tx.closing) {
			send_eof = true;
			pthread_mutex_unlock(&ps_tx.lock);
			if (send_eof) {
				struct ps_data_frame_hdr eof_hdr = {
					.seq_no = PS_DATA_SEQ_EOF,
				};

				if (stream_send_full(st->sk, st->tls, &eof_hdr, sizeof(eof_hdr), "stream EOF")) {
					pthread_mutex_lock(&ps_tx.lock);
					ps_tx.failed = true;
					pthread_cond_broadcast(&ps_tx.cond_not_full);
					pthread_cond_broadcast(&ps_tx.cond_drained);
					pthread_mutex_unlock(&ps_tx.lock);
				}
			}
			break;
		}

		job = ps_tx.queue[ps_tx.q_head];
		ps_tx.q_head = (ps_tx.q_head + 1) % ps_tx.q_cap;
		ps_tx.q_count--;
		ps_tx.in_flight++;
		pthread_cond_signal(&ps_tx.cond_not_full);
		pthread_mutex_unlock(&ps_tx.lock);

		if (ps_tx_send_job(st, &job)) {
			xfree(job.raw_buf);
			pthread_mutex_lock(&ps_tx.lock);
			ps_tx.in_flight--;
			ps_tx.failed = true;
			pthread_cond_broadcast(&ps_tx.cond_not_empty);
			pthread_cond_broadcast(&ps_tx.cond_not_full);
			pthread_cond_broadcast(&ps_tx.cond_drained);
			pthread_mutex_unlock(&ps_tx.lock);
			break;
		}

		xfree(job.raw_buf);
		pthread_mutex_lock(&ps_tx.lock);
		ps_tx.in_flight--;
		if (ps_tx.q_count == 0 && ps_tx.in_flight == 0)
			pthread_cond_broadcast(&ps_tx.cond_drained);
		pthread_mutex_unlock(&ps_tx.lock);
	}

	return NULL;
}

static int ps_tx_sync(void)
{
	struct page_server_iov pi = {
		.cmd = PS_IOV_STREAMS_SYNC,
	};
	int32_t status = -1;
	u64 target_seq;

	if (!ps_tx.active)
		return 0;

	pthread_mutex_lock(&ps_tx.lock);
	while (!ps_tx.failed && (ps_tx.q_count > 0 || ps_tx.in_flight > 0))
		pthread_cond_wait(&ps_tx.cond_drained, &ps_tx.lock);
	if (ps_tx.failed) {
		pthread_mutex_unlock(&ps_tx.lock);
		return -1;
	}
	target_seq = ps_tx.next_seq;
	pthread_mutex_unlock(&ps_tx.lock);

	if (target_seq == ps_tx.synced_seq)
		return 0;

	pi.nr_pages = target_seq;
	if (send_psi(page_server_sk, &pi)) {
		pthread_mutex_lock(&ps_tx.lock);
		ps_tx.failed = true;
		pthread_mutex_unlock(&ps_tx.lock);
		return -1;
	}
	tcp_nodelay(page_server_sk, true);

	if (recv_full(page_server_sk, &status, sizeof(status), "page-server streams sync status") || status != 0) {
		pr_err("Page-server multi-stream sync failed (status=%d)\n", status);
		pthread_mutex_lock(&ps_tx.lock);
		ps_tx.failed = true;
		pthread_mutex_unlock(&ps_tx.lock);
		return -1;
	}

	ps_tx.synced_seq = target_seq;
	return 0;
}

static int ps_tx_shutdown(bool abort_mode)
{
	unsigned int i;
	bool had_error;

	if (!ps_tx.active)
		return 0;

	pthread_mutex_lock(&ps_tx.lock);
	ps_tx.closing = true;
	if (abort_mode)
		ps_tx.failed = true;
	pthread_cond_broadcast(&ps_tx.cond_not_empty);
	pthread_cond_broadcast(&ps_tx.cond_not_full);
	pthread_cond_broadcast(&ps_tx.cond_drained);
	pthread_mutex_unlock(&ps_tx.lock);

	for (i = 0; i < ps_tx.nr_streams; i++) {
		if (abort_mode && ps_tx.streams[i].sk >= 0)
			shutdown(ps_tx.streams[i].sk, SHUT_RDWR);
		if (ps_tx.streams[i].started) {
			pthread_join(ps_tx.streams[i].tid, NULL);
			ps_tx.streams[i].started = false;
		}
	}

	had_error = ps_tx.failed;

	/* Free any jobs left in queue after an error/abort. */
	while (ps_tx.q_count > 0) {
		xfree(ps_tx.queue[ps_tx.q_head].raw_buf);
		ps_tx.q_head = (ps_tx.q_head + 1) % ps_tx.q_cap;
		ps_tx.q_count--;
	}

	for (i = 0; i < ps_tx.nr_streams; i++) {
		tls_conn_terminate(ps_tx.streams[i].tls, had_error);
		ps_tx.streams[i].tls = NULL;
		close_safe(&ps_tx.streams[i].sk);
	}

	xfree(ps_tx.queue);
	ps_tx.queue = NULL;
	pthread_cond_destroy(&ps_tx.cond_drained);
	pthread_cond_destroy(&ps_tx.cond_not_full);
	pthread_cond_destroy(&ps_tx.cond_not_empty);
	pthread_mutex_destroy(&ps_tx.lock);
	ps_tx.active = false;

	return had_error ? -1 : 0;
}

static int ps_tx_init(unsigned int nr_streams)
{
	struct page_server_iov pi = {
		.cmd = PS_IOV_STREAMS_INIT,
		.nr_pages = nr_streams,
	};
	u64 session_id = 0;
	int32_t ack = -1, ready = -1;
	unsigned int i;

	if (nr_streams < 2 || nr_streams > PS_MAX_STREAMS) {
		pr_err("Invalid page-server stream count %u\n", nr_streams);
		return -1;
	}

	if (getrandom(&session_id, sizeof(session_id), 0) != (ssize_t)sizeof(session_id) || !session_id)
		session_id = ((u64)getpid() << 32) ^ (u64)time(NULL) ^ 0x9e3779b97f4a7c15ULL;
	pi.vaddr = session_id;

	if (send_psi(page_server_sk, &pi))
		return -1;
	tcp_nodelay(page_server_sk, true);

	if (recv_full(page_server_sk, &ack, sizeof(ack), "page-server streams init ack") || ack != 0) {
		pr_err("Page-server rejected multi-stream init (ack=%d)\n", ack);
		return -1;
	}

	memset(&ps_tx, 0, sizeof(ps_tx));
	ps_tx.nr_streams = nr_streams;
	for (i = 0; i < PS_MAX_STREAMS; i++)
		ps_tx.streams[i].sk = -1;

	pthread_mutex_init(&ps_tx.lock, NULL);
	pthread_cond_init(&ps_tx.cond_not_empty, NULL);
	pthread_cond_init(&ps_tx.cond_not_full, NULL);
	pthread_cond_init(&ps_tx.cond_drained, NULL);
	ps_tx.q_cap = (size_t)nr_streams * 4;
	ps_tx.queue = xzalloc(ps_tx.q_cap * sizeof(*ps_tx.queue));
	if (!ps_tx.queue)
		goto err_clean;
	ps_tx.active = true;

	for (i = 0; i < nr_streams; i++) {
		struct ps_stream_hello hello = {
			.magic = PS_STREAM_MAGIC,
			.version = PS_STREAM_VERSION,
			.session_id = session_id,
			.stream_id = i,
			.flags = 0,
		};
		int sk = setup_tcp_client(opts.addr);

		if (sk < 0)
			goto err_clean;
		ps_tx.streams[i].sk = sk;
		ps_tx.streams[i].id = i;
		if (opts.tls) {
			ps_tx.streams[i].tls = tls_conn_init(sk, false);
			if (!ps_tx.streams[i].tls)
				goto err_clean;
		}
		if (stream_send_full(sk, ps_tx.streams[i].tls, &hello, sizeof(hello), "stream hello"))
			goto err_clean;
	}

	if (recv_full(page_server_sk, &ready, sizeof(ready), "page-server streams ready") || ready != 0) {
		pr_err("Page-server failed to start multi-stream receivers (ready=%d)\n", ready);
		goto err_clean;
	}

	for (i = 0; i < nr_streams; i++) {
		if (ps_spawn_worker(&ps_tx.streams[i].tid, ps_tx_worker, &ps_tx.streams[i]))
			goto err_clean;
		ps_tx.streams[i].started = true;
	}

	pr_info("Established %u parallel page-server data streams\n", nr_streams);
	return 0;

err_clean:
	if (ps_tx.active) {
		ps_tx_shutdown(true);
	} else {
		pthread_cond_destroy(&ps_tx.cond_drained);
		pthread_cond_destroy(&ps_tx.cond_not_full);
		pthread_cond_destroy(&ps_tx.cond_not_empty);
		pthread_mutex_destroy(&ps_tx.lock);
	}
	return -1;
}

static int ps_tx_enqueue(struct ps_tx_job *job)
{
	pthread_mutex_lock(&ps_tx.lock);
	while (!ps_tx.failed && ps_tx.q_count == ps_tx.q_cap)
		pthread_cond_wait(&ps_tx.cond_not_full, &ps_tx.lock);
	if (ps_tx.failed) {
		pthread_mutex_unlock(&ps_tx.lock);
		xfree(job->raw_buf);
		return -1;
	}
	job->seq_no = ps_tx.next_seq++;
	ps_tx.queue[ps_tx.q_tail] = *job;
	ps_tx.q_tail = (ps_tx.q_tail + 1) % ps_tx.q_cap;
	ps_tx.q_count++;
	pthread_cond_signal(&ps_tx.cond_not_empty);
	pthread_mutex_unlock(&ps_tx.lock);
	return 0;
}

static int write_pagemap_to_server_multistream(struct page_xfer *xfer, struct iovec *iov, u32 flags)
{
	if (!(flags & PE_PRESENT)) {
		if (ps_tx_sync())
			return -1;
		return write_pagemap_to_server(xfer, iov, flags);
	}

	xfer->pending_pe.vaddr = encode_pointer(iov->iov_base);
	xfer->pending_pe.nr_pages = iov->iov_len / PAGE_SIZE;
	xfer->pending_pe.flags = flags;
	return 0;
}

static int write_pages_to_server_multistream(struct page_xfer *xfer, int p, unsigned long len)
{
	unsigned long nr_pages, pages_done = 0;
	unsigned long max_chunk_pages;

	if (len % PAGE_SIZE) {
		pr_err("Unaligned multi-stream transfer length %lu\n", len);
		return -1;
	}

	nr_pages = len / PAGE_SIZE;
	if (nr_pages != xfer->pending_pe.nr_pages) {
		pr_err("Multi-stream write_pages (%lu) does not match pending pagemap (%lu)\n",
		       nr_pages, xfer->pending_pe.nr_pages);
		return -1;
	}

	max_chunk_pages = COMPRESS_BATCH_MAX_BYTES / PAGE_SIZE;
	if (opts.compress_mode) {
		unsigned int bp = ps_compress_block_pages();

		if (bp > 1) {
			max_chunk_pages = (max_chunk_pages / bp) * bp;
			if (!max_chunk_pages)
				max_chunk_pages = bp;
		}
	}

	while (pages_done < nr_pages) {
		unsigned long cur_pages = min(nr_pages - pages_done, max_chunk_pages);
		size_t cur_bytes = cur_pages * PAGE_SIZE;
		char *buf = xmalloc(cur_bytes);
		struct ps_tx_job job;

		if (!buf)
			return -1;
		if (read_pipe_full(p, buf, cur_bytes)) {
			xfree(buf);
			return -1;
		}

		job.dst_id = xfer->dst_id;
		job.vaddr = xfer->pending_pe.vaddr + pages_done * PAGE_SIZE;
		job.nr_pages = cur_pages;
		job.flags = xfer->pending_pe.flags;
		job.force_raw = xfer->force_raw;
		job.raw_buf = buf;

		if (ps_tx_enqueue(&job))
			return -1;

		pages_done += cur_pages;
	}

	return 0;
}

static void close_server_xfer(struct page_xfer *xfer)
{
	if (ps_tx.active)
		(void)ps_tx_sync();
	compression_pool_destroy(xfer->comp_pool);
	xfer->comp_pool = NULL;
	xfer->sk = -1;
}

static int open_page_server_xfer(struct page_xfer *xfer, int fd_type, unsigned long img_id)
{
	char has_parent;
	struct page_server_iov pi = {
		.cmd = PS_IOV_OPEN2,
	};

	if (ps_tx.active && ps_tx_sync())
		return -1;

	xfer->sk = page_server_sk;
	xfer->comp_pool = NULL;
	if (ps_tx.active) {
		xfer->write_pagemap = write_pagemap_to_server_multistream;
		xfer->write_pages = write_pages_to_server_multistream;
	} else {
		xfer->write_pagemap = write_pagemap_to_server;
		if (!opts.compress_mode)
			xfer->write_pages = write_pages_to_server;
		else if (ps_compress_block_pages() > 1)
			xfer->write_pages = write_pages_to_server_compressed_block;
		else
			xfer->write_pages = write_pages_to_server_compressed;
	}
	xfer->close = close_server_xfer;
	xfer->dst_id = encode_pm(fd_type, img_id);
	xfer->parent = NULL;

	pi.dst_id = xfer->dst_id;
	if (send_psi(xfer->sk, &pi)) {
		pr_perror("Can't write to page server");
		return -1;
	}

	/* Push the command NOW */
	tcp_nodelay(xfer->sk, true);

	if (recv_full(xfer->sk, &has_parent, sizeof(has_parent), "page-server open response")) {
		return -1;
	}

	if (has_parent)
		xfer->parent = (void *)1; /* This is required for generate_iovs() */

	return 0;
}

/* local xfer */
/* Toggle O_DIRECT on the pages image fd. */
static int set_o_direct(int fd)
{
	int fl = fcntl(fd, F_GETFL);

	if (fl < 0)
		return -1;
	return fcntl(fd, F_SETFL, fl | O_DIRECT);
}

static int clear_o_direct(int fd)
{
	int fl = fcntl(fd, F_GETFL);

	if (fl < 0)
		return -1;
	return fcntl(fd, F_SETFL, fl & ~O_DIRECT);
}

static int check_pagehole_in_parent(struct page_read *p, struct iovec *iov);

static int write_pagemap_loc_compressed(struct page_xfer *xfer, struct iovec *iov, u32 flags)
{
	int ret;

	if (flags & PE_PRESENT) {
		unsigned long nr_pages;
		unsigned int block_pages = 0;
		size_t total_blocks;

		if (opts.auto_dedup && xfer->parent != NULL) {
			ret = dedup_one_iovec(xfer->parent, encode_pointer(iov->iov_base), iov->iov_len);
			if (ret == -1) {
				pr_err("Auto-deduplication failed\n");
				return ret;
			}
		}

		nr_pages = iov->iov_len / PAGE_SIZE;
		block_pages = opts.compress_block_size ? opts.compress_block_size / PAGE_SIZE : 1;
		if (block_pages == 0 || block_pages > MAX_BLOCK_PAGES) {
			pr_err("Invalid block_pages %u\n", block_pages);
			return -1;
		}
		total_blocks = block_nr_blocks(nr_pages, block_pages);

		/* Buffer the entry; write_pages will flush it. */
		xfer->pending_pe.vaddr = encode_pointer(iov->iov_base);
		xfer->pending_pe.nr_pages = nr_pages;
		xfer->pending_pe.flags = flags;
		xfer->pending_pe.b_layout.pages_per_block = block_pages;
		xfer->pending_pe.b_layout.nr_blocks = total_blocks;
		xfer->pending_pe.b_layout.sizes = xzalloc(total_blocks * sizeof(uint32_t));
		if (!xfer->pending_pe.b_layout.sizes)
			return -1;
		xfer->pending_pe.b_layout.delta_bitmap = NULL;
		xfer->pending_pe.b_layout.delta_bitmap_len = 0;
		if (opts.compress_delta && xfer->parent != NULL) {
			size_t bmap_len = block_delta_bitmap_bytes(total_blocks);

			xfer->pending_pe.b_layout.delta_bitmap = xzalloc(bmap_len);
			if (!xfer->pending_pe.b_layout.delta_bitmap) {
				xfree(xfer->pending_pe.b_layout.sizes);
				xfer->pending_pe.b_layout.sizes = NULL;
				return -1;
			}
			xfer->pending_pe.b_layout.delta_bitmap_len = bmap_len;
		}
		xfer->pending_pe.n_compressed = 0;
		xfer->pending_pe.b_layout.total_bytes = 0;
		xfer->pending_pe.payload_started = false;
		return 0;
	}

	/* Non-present pages (holes, parent refs): write immediately */
	if (flags & PE_PARENT) {
		if (xfer->parent != NULL) {
			ret = check_pagehole_in_parent(xfer->parent, iov);
			if (ret) {
				pr_err("Hole %p - %p not found in parent\n",
				       iov->iov_base, iov->iov_base + iov->iov_len);
				return -1;
			}
		}
	}

	{
		PagemapEntry pe = PAGEMAP_ENTRY__INIT;

		pe.vaddr = encode_pointer(iov->iov_base);
		pe.nr_pages = iov->iov_len / PAGE_SIZE;
		pe.has_flags = true;
		pe.flags = flags;
		pe.has_nr_pages = true;

		if (pb_write_one(xfer->pmi, &pe, PB_PAGEMAP) < 0)
			return -1;
	}

	return 0;
}

/*
 * Write exactly @size bytes to @fd, handling short writes and EINTR.
 */
static int write_fd_full(int fd, const void *buf, size_t size)
{
	size_t done = 0;

	while (done < size) {
		ssize_t ret = write(fd, (const char *)buf + done, size - done);

		if (ret < 0) {
			if (errno == EINTR)
				continue;
			pr_perror("Unable to write image data");
			return -1;
		}
		if (ret == 0) {
			pr_err("Unable to write image data: wrote 0 bytes\n");
			return -1;
		}
		done += ret;
	}
	return 0;
}

#define PAGE_PADDING_CHUNK 4096

static int account_pages_image_bytes(struct page_xfer *xfer, size_t size)
{
	if (size > UINT64_MAX - xfer->pages_image_offset) {
		pr_err("Pages image offset overflows after %zu bytes\n", size);
		return -1;
	}
	xfer->pages_image_offset += size;
	return 0;
}

static int write_pages_image_data(struct page_xfer *xfer, const void *buf, size_t size)
{
	if (write_fd_full(img_raw_fd(xfer->pi), buf, size))
		return -1;
	return account_pages_image_bytes(xfer, size);
}

/*
 * A raw extent restored directly into page-aligned memory is substantially
 * slower when its pages-image offset has a different page phase.  Mark and
 * align compression-path entries whose first stored block is raw.  This
 * includes every entry that later drops compression metadata because all its
 * blocks fell back to raw storage.
 */
static int align_pages_image_payload(struct page_xfer *xfer, u32 *flags)
{
	static const char zero[PAGE_PADDING_CHUNK];
	size_t padding = (PAGE_SIZE - xfer->pages_image_offset % PAGE_SIZE) % PAGE_SIZE;

	while (padding) {
		size_t chunk = min(padding, sizeof(zero));

		if (write_pages_image_data(xfer, zero, chunk))
			return -1;
		padding -= chunk;
	}
	*flags |= PE_PAYLOAD_ALIGNED;
	return 0;
}

static int write_compressed_payload(struct page_xfer *xfer, const void *buf, size_t size, bool raw)
{
	if (!xfer->pending_pe.payload_started) {
		xfer->pending_pe.payload_started = true;
		if (raw && align_pages_image_payload(xfer, &xfer->pending_pe.flags))
			return -1;
	}

	return write_pages_image_data(xfer, buf, size);
}

/*
 * Read exactly @count bytes from @fd into @buf, looping over short reads.
 */
static int read_pipe_full(int fd, void *buf, size_t count)
{
	size_t done = 0;

	while (done < count) {
		ssize_t ret = read(fd, (char *)buf + done, count - done);

		if (ret < 0) {
			if (errno == EINTR)
				continue;
			pr_perror("Unable to read page data");
			return -1;
		}
		if (ret == 0) {
			pr_err("A pipe was closed unexpectedly\n");
			return -1;
		}
		done += ret;
	}
	return 0;
}

static bool pending_entry_is_all_raw(const struct page_xfer *xfer)
{
	unsigned int block_pages = xfer->pending_pe.b_layout.pages_per_block;
	size_t i;

	for (i = 0; i < xfer->pending_pe.b_layout.nr_blocks; i++) {
		unsigned long pages_done = i * (unsigned long)block_pages;
		unsigned long pages_left = xfer->pending_pe.nr_pages - pages_done;
		unsigned int cur_pages = pages_left < block_pages ? (unsigned int)pages_left : block_pages;
		size_t block_bytes = (size_t)cur_pages * PAGE_SIZE;

		if (xfer->pending_pe.b_layout.sizes[i] != block_bytes)
			return false;
	}

	return true;
}

static int write_pages_loc_compressed(struct page_xfer *xfer, int p, unsigned long len)
{
	int acceleration = LZ4_DEFAULT_ACCELERATION;
	unsigned int block_pages = xfer->pending_pe.b_layout.pages_per_block;
	size_t block_bytes_max, cap, max_batch_blocks;
	unsigned long pages_done, nr_call_pages, pages_left_call, nr_call_blocks;
	char *src_buf = NULL, *parent_buf = NULL, *dst_buf = NULL;
	struct compress_job *jobs = NULL;
	bool use_delta = xfer->pending_pe.b_layout.delta_bitmap != NULL;
	int rc = -1;

	if (len % PAGE_SIZE) {
		pr_err("write_pages len %lu is not page-aligned\n", len);
		return -1;
	}
	nr_call_pages = len / PAGE_SIZE;
	pages_done = (unsigned long)xfer->pending_pe.n_compressed * block_pages;
	if (nr_call_pages > xfer->pending_pe.nr_pages - pages_done) {
		pr_err("write_pages len %lu exceeds pending pagemap (%lu pages)\n", len, xfer->pending_pe.nr_pages);
		return -1;
	}

	/*
	 * LZ4 acceleration controls the speed/ratio tradeoff.
	 * Value 1 probes the most hash table positions, giving
	 * the best ratio. Higher values skip more candidates
	 * for faster but less thorough compression.
	 */
	if (opts.compress_acceleration)
		acceleration = opts.compress_acceleration;

	/*
	 * Compress batches of up to COMPRESS_BATCH_MAX_BYTES in parallel via
	 * xfer->comp_pool. The last block may be short if nr_pages % block_pages != 0.
	 */
	block_bytes_max = (size_t)block_pages * PAGE_SIZE;
	cap = BLOCK_COMPRESSED_SIZE_BOUND(block_pages);
	nr_call_blocks = block_nr_blocks(nr_call_pages, block_pages);
	max_batch_blocks = COMPRESS_BATCH_MAX_BYTES / block_bytes_max;
	if (!max_batch_blocks)
		max_batch_blocks = 1;
	if (max_batch_blocks > nr_call_blocks)
		max_batch_blocks = nr_call_blocks;

	src_buf = xmalloc(max_batch_blocks * block_bytes_max);
	dst_buf = xmalloc(max_batch_blocks * cap);
	jobs = xmalloc(max_batch_blocks * sizeof(*jobs));
	if (use_delta)
		parent_buf = xmalloc(max_batch_blocks * block_bytes_max);
	if (!src_buf || !dst_buf || !jobs || (use_delta && !parent_buf))
		goto block_out;

	pages_left_call = nr_call_pages;
	while (pages_left_call > 0) {
		size_t batch_jobs = 0, i;
		unsigned long batch_pages = 0;
		unsigned long cur_vaddr = xfer->pending_pe.vaddr +
					  (pages_done + (nr_call_pages - pages_left_call)) * PAGE_SIZE;

		if (compress_pipe_batch(xfer, p, block_pages, pages_left_call, max_batch_blocks,
					acceleration, src_buf, parent_buf, cur_vaddr, dst_buf, cap,
					jobs, &batch_jobs, &batch_pages))
			goto block_out;

		for (i = 0; i < batch_jobs; i++) {
			size_t idx = xfer->pending_pe.n_compressed++;
			int cs = jobs[i].compressed_size;
			size_t block_bytes = (size_t)jobs[i].pages * PAGE_SIZE;

			xfer->pending_pe.b_layout.sizes[idx] = cs;
			xfer->pending_pe.b_layout.total_bytes += cs;
			if (use_delta && jobs[i].used_delta)
				block_delta_set(xfer->pending_pe.b_layout.delta_bitmap, idx);
			if (cs > 0 && write_compressed_payload(xfer, jobs[i].dst, cs, (size_t)cs == block_bytes))
				goto block_out;
		}

		pages_left_call -= batch_pages;
	}

	rc = 0;
block_out:
	xfree(jobs);
	xfree(parent_buf);
	xfree(src_buf);
	xfree(dst_buf);
	if (rc < 0)
		return -1;

	/* When all blocks are compressed, flush the pagemap entry */
	if (xfer->pending_pe.n_compressed == xfer->pending_pe.b_layout.nr_blocks) {
		PagemapEntry pe = PAGEMAP_ENTRY__INIT;
		PagemapBlocks blocks = PAGEMAP_BLOCKS__INIT;
		bool any_delta = delta_bitmap_has_any(xfer->pending_pe.b_layout.delta_bitmap,
						      xfer->pending_pe.b_layout.delta_bitmap_len);
		bool all_raw = !any_delta && pending_entry_is_all_raw(xfer);

		pe.vaddr = xfer->pending_pe.vaddr;
		pe.nr_pages = xfer->pending_pe.nr_pages;
		pe.has_flags = true;
		pe.flags = xfer->pending_pe.flags;
		pe.has_nr_pages = true;
		/*
		 * An entry for which every block fell back to raw has exactly the
		 * same contiguous payload as an ordinary page image. Omitting the
		 * compression metadata lets restore take the uncompressed fast path.
		 */
		if (!all_raw) {
			blocks.block_sizes = xfer->pending_pe.b_layout.sizes;
			blocks.n_block_sizes = xfer->pending_pe.b_layout.nr_blocks;
			blocks.total_payload_size = xfer->pending_pe.b_layout.total_bytes;
			blocks.pages_per_block = block_pages;
			if (any_delta) {
				blocks.has_delta_bitmap = true;
				blocks.delta_bitmap.data = xfer->pending_pe.b_layout.delta_bitmap;
				blocks.delta_bitmap.len = xfer->pending_pe.b_layout.delta_bitmap_len;
			}
			pe.blocks = &blocks;
		}

		if (pb_write_one(xfer->pmi, &pe, PB_PAGEMAP) < 0)
			return -1;

		xfree(xfer->pending_pe.b_layout.sizes);
		xfer->pending_pe.b_layout.sizes = NULL;
		xfree(xfer->pending_pe.b_layout.delta_bitmap);
		xfer->pending_pe.b_layout.delta_bitmap = NULL;
		xfer->pending_pe.b_layout.delta_bitmap_len = 0;
		xfer->pending_pe.payload_started = false;
	}

	return 0;
}

static int write_pages_loc(struct page_xfer *xfer, int p, unsigned long len)
{
	ssize_t ret;
	ssize_t curr = 0;
	int img_fd = img_raw_fd(xfer->pi);

	while (1) {
		ret = splice(p, NULL, img_fd, NULL, len - curr, SPLICE_F_MOVE);
		if (ret == -1) {
			/*
			 * splice() to an O_DIRECT fd performs direct I/O on
			 * filesystems that support it (ext4, xfs) and fails with
			 * EFAULT (or EINVAL) on those that do not. Recover by
			 * clearing O_DIRECT and retrying the remainder buffered;
			 * only whole pages were spliced so far, so the file
			 * offset stays block-aligned across the switch.
			 */
			if (xfer->pi_use_direct && (errno == EFAULT || errno == EINVAL)) {
				pr_warn("splice() rejected O_DIRECT on the pages image, falling back to buffered I/O\n");
				if (clear_o_direct(img_fd) < 0) {
					pr_perror("Unable to clear O_DIRECT on the pages image");
					return -1;
				}
				xfer->pi_use_direct = false;
				continue;
			}
			pr_perror("Unable to splice data");
			return -1;
		}
		if (ret == 0) {
			pr_err("A pipe was closed unexpectedly\n");
			return -1;
		}
		curr += ret;
		if (curr == len)
			break;
	}

	return account_pages_image_bytes(xfer, len);
}

static int check_pagehole_in_parent(struct page_read *p, struct iovec *iov)
{
	int ret;
	unsigned long off, end;

	/*
	 * Try to find pagemap entry in parent, from which
	 * the data will be read on restore.
	 *
	 * This is the optimized version of the page-by-page
	 * read_pagemap_page routine.
	 */

	pr_debug("Checking %p - %p hole\n", iov->iov_base, iov->iov_base + iov->iov_len);
	off = (unsigned long)iov->iov_base;
	end = off + iov->iov_len;
	while (1) {
		unsigned long pend;

		ret = p->seek_pagemap(p, off);
		if (ret <= 0 || !p->pe) {
			pr_err("Missing %lx in parent pagemap\n", off);
			return -1;
		}

		pr_debug("\tFound %" PRIx64 " - %" PRIx64 "\n",
			 p->pe->vaddr, p->pe->vaddr + pagemap_len(p->pe));

		/*
		 * The pagemap entry in parent may happen to be
		 * shorter, than the hole we write. In this case
		 * we should go ahead and check the remainder.
		 */

		pend = p->pe->vaddr + pagemap_len(p->pe);
		if (end <= pend)
			return 0;

		pr_debug("\t\tcontinue on %lx\n", pend);
		off = pend;
	}
}

static int write_pagemap_loc(struct page_xfer *xfer, struct iovec *iov, u32 flags)
{
	int ret;
	PagemapEntry pe = PAGEMAP_ENTRY__INIT;

	pe.vaddr = encode_pointer(iov->iov_base);
	pe.nr_pages = iov->iov_len / PAGE_SIZE;
	pe.has_flags = true;
	pe.flags = flags;
	pe.has_nr_pages = true;

	if (flags & PE_PRESENT) {
		if (opts.auto_dedup && xfer->parent != NULL) {
			ret = dedup_one_iovec(xfer->parent, pe.vaddr, pagemap_len(&pe));
			if (ret == -1) {
				pr_perror("Auto-deduplication failed");
				return ret;
			}
		}
	} else if (flags & PE_PARENT) {
		if (xfer->parent != NULL) {
			ret = check_pagehole_in_parent(xfer->parent, iov);
			if (ret) {
				pr_err("Hole %p - %p not found in parent\n",
				       iov->iov_base, iov->iov_base + iov->iov_len);
				return -1;
			}
		}
	}

	if (pb_write_one(xfer->pmi, &pe, PB_PAGEMAP) < 0)
		return -1;

	return 0;
}

static void close_page_xfer(struct page_xfer *xfer)
{
	compression_pool_destroy(xfer->comp_pool);
	xfer->comp_pool = NULL;
	if (xfer->parent != NULL) {
		xfer->parent->close(xfer->parent);
		xfree(xfer->parent);
		xfer->parent = NULL;
	}
	xfree(xfer->pending_pe.b_layout.sizes);
	xfer->pending_pe.b_layout.sizes = NULL;
	xfree(xfer->pending_pe.b_layout.delta_bitmap);
	xfer->pending_pe.b_layout.delta_bitmap = NULL;
	xfer->pending_pe.b_layout.delta_bitmap_len = 0;
	close_image(xfer->pi);
	close_image(xfer->pmi);
}

static int open_page_local_xfer(struct page_xfer *xfer, int fd_type, unsigned long img_id, bool compress)
{
	u32 pages_id;

	xfer->comp_pool = NULL;
	xfer->pmi = open_image(fd_type, O_DUMP, img_id);
	if (!xfer->pmi)
		return -1;

	xfer->pi = open_pages_image(O_DUMP, xfer->pmi, &pages_id);
	if (!xfer->pi)
		goto err_pmi;

	/*
	 * Buffered by default. O_DIRECT (--image-io-mode=direct) is enabled
	 * later by open_page_xfer() for local dump output; page-server receive
	 * images stay buffered.
	 */
	xfer->pi_use_direct = false;

	/*
	 * Open page-read for parent images (if it exists). It will
	 * be used for two things:
	 * 1) when writing a page, those from parent will be dedup-ed
	 * 2) when writing a hole, the respective place would be checked
	 *    to exist in parent (either pagemap or hole)
	 */
	xfer->parent = NULL;
	if (fd_type == CR_FD_PAGEMAP || fd_type == CR_FD_SHMEM_PAGEMAP) {
		int ret;
		int pfd;
		int pr_flags = PR_FORCE_LOCAL | ((fd_type == CR_FD_PAGEMAP) ? PR_TASK : PR_SHMEM);

		if (open_parent(get_service_fd(IMG_FD_OFF), &pfd))
			goto err_pi;
		if (pfd < 0)
			goto out;

		xfer->parent = xmalloc(sizeof(*xfer->parent));
		if (!xfer->parent) {
			close(pfd);
			goto err_pi;
		}

		ret = open_page_read_at(pfd, img_id, xfer->parent, pr_flags);
		if (ret <= 0) {
			pr_perror("No parent image found, though parent directory is set");
			xfree(xfer->parent);
			xfer->parent = NULL;
			close(pfd);
			goto out;
		}
		close(pfd);
	}

out:
	xfer->pending_pe.b_layout.sizes = NULL;
	xfer->pending_pe.b_layout.delta_bitmap = NULL;
	xfer->pending_pe.b_layout.delta_bitmap_len = 0;
	xfer->pending_pe.payload_started = false;
	xfer->pages_image_offset = 0;
	xfer->force_raw = false;
	if (compress) {
		xfer->write_pagemap = write_pagemap_loc_compressed;
		xfer->write_pages = write_pages_loc_compressed;
	} else {
		xfer->write_pagemap = write_pagemap_loc;
		xfer->write_pages = write_pages_loc;
	}
	xfer->close = close_page_xfer;
	return 0;

err_pi:
	close_image(xfer->pi);
err_pmi:
	close_image(xfer->pmi);
	return -1;
}

int open_page_xfer(struct page_xfer *xfer, int fd_type, unsigned long img_id)
{
	int ret;

	xfer->offset = 0;
	xfer->transfer_lazy = true;
	xfer->force_raw = false;

	if (opts.use_page_server)
		return open_page_server_xfer(xfer, fd_type, img_id);

	ret = open_page_local_xfer(xfer, fd_type, img_id, opts.compress_mode != COMPRESS_OFF);
	if (ret)
		return ret;

	/*
	 * Direct mode, local non-streaming dump: set O_DIRECT on the pages
	 * image fd so write_pages_loc() splices with direct I/O. Keep
	 * compressed pages buffered because compressed blocks are
	 * variable-length and not guaranteed to satisfy O_DIRECT alignment.
	 * splice() honors O_DIRECT on filesystems that support it and falls
	 * back to buffered I/O otherwise; if fcntl() fails the fd stays
	 * buffered.
	 */
	if (opts.image_io_mode == IMAGE_IO_DIRECT && !opts.stream && !opts.compress_mode)
		xfer->pi_use_direct = (set_o_direct(img_raw_fd(xfer->pi)) == 0);

	return 0;
}

static int page_xfer_dump_hole(struct page_xfer *xfer, struct iovec *hole, u32 flags)
{
	BUG_ON(hole->iov_base < (void *)xfer->offset);
	hole->iov_base -= xfer->offset;
	pr_debug("\th %p [%u]\n", hole->iov_base, (unsigned int)(hole->iov_len / PAGE_SIZE));

	if (xfer->write_pagemap(xfer, hole, flags))
		return -1;

	return 0;
}

static int get_hole_flags(struct page_pipe *pp, int n)
{
	unsigned int hole_flags = pp->hole_flags[n];

	if (hole_flags == PP_HOLE_PARENT)
		return PE_PARENT;
	else
		BUG();

	return -1;
}

static int dump_holes(struct page_xfer *xfer, struct page_pipe *pp, unsigned int *cur_hole, void *limit)
{
	int ret;

	for (; *cur_hole < pp->free_hole; (*cur_hole)++) {
		struct iovec hole = pp->holes[*cur_hole];
		u32 hole_flags;

		if (limit && hole.iov_base >= limit)
			break;

		hole_flags = get_hole_flags(pp, *cur_hole);
		ret = page_xfer_dump_hole(xfer, &hole, hole_flags);
		if (ret)
			return ret;
	}

	return 0;
}

static inline u32 ppb_xfer_flags(struct page_xfer *xfer, struct page_pipe_buf *ppb)
{
	if (ppb->flags & PPB_LAZY)
		/*
		 * Pages that can be lazily restored are always marked as such.
		 * In the case we actually transfer them into image mark them
		 * as present as well.
		 */
		return (xfer->transfer_lazy ? PE_PRESENT : 0) | PE_LAZY;
	else
		return PE_PRESENT;
}

/*
 * Optimized pre-dump algorithm
 * ==============================
 *
 * Note: Please refer man(2) page of process_vm_readv syscall.
 *
 * The following discussion covers the possibly faulty-iov
 * locations in an iovec, which hinders process_vm_readv from
 * dumping the entire iovec in a single invocation.
 *
 * Memory layout of target process:
 *
 * Pages: A        B        C
 *	  +--------+--------+--------+--------+--------+--------+
 *	  |||||||||||||||||||||||||||||||||||||||||||||||||||||||
 *	  +--------+--------+--------+--------+--------+--------+
 *
 * Single "iov" representation: {starting_address, length_in_bytes}
 * An iovec is array of iov-s.
 *
 * NOTE: For easy representation and discussion purpose, we carry
 *	 out further discussion at "page granularity".
 *	 length_in_bytes will represent page count in iov instead
 *	 of byte count. Same assumption applies for the syscall's
 *	 return value. Instead of returning the number of bytes
 *	 read, it returns a page count.
 *
 * For above memory mapping, generated iovec: {A,1}{B,1}{C,4}
 *
 * This iovec remains unmodified once generated. At the same
 * time some of memory regions listed in iovec may get modified
 * (unmap/change protection) by the target process while syscall
 * is trying to dump iovec regions.
 *
 * Case 1:
 *	A is unmapped, {A,1} become faulty iov
 *
 *      A        B        C
 *      +--------+--------+--------+--------+--------+--------+
 *      |        ||||||||||||||||||||||||||||||||||||||||||||||
 *      +--------+--------+--------+--------+--------+--------+
 *      ^        ^
 *      |        |
 *      start    |
 *      (1)      |
 *               start
 *               (2)
 *
 *	process_vm_readv will return -1. Increment start pointer(2),
 *	syscall will process {B,1}{C,4} in one go and copy 5 pages
 *	to userbuf from iov-B and iov-C.
 *
 * Case 2:
 *	B is unmapped, {B,1} become faulty iov
 *
 *      A        B        C
 *      +--------+--------+--------+--------+--------+--------+
 *      |||||||||         |||||||||||||||||||||||||||||||||||||
 *      +--------+--------+--------+--------+--------+--------+
 *      ^                 ^
 *      |                 |
 *      start             |
 *      (1)               |
 *                        start
 *                        (2)
 *
 *	process_vm_readv will return 1, i.e. page A copied to
 *	userbuf successfully and syscall stopped, since B got
 *	unmapped.
 *
 *	Increment the start pointer to C(2) and invoke syscall.
 *	Userbuf contains 5 pages overall from iov-A and iov-C.
 *
 * Case 3:
 *	This case deals with partial unmapping of iov representing
 *	more than one pagesize region.
 *
 *	Syscall can't process such faulty iov as whole. So we
 *	process such regions part-by-part and form new sub-iovs
 *	in aux_iov from successfully processed pages.
 *
 *
 *	Part 3.1:
 *		First page of C is unmapped
 *
 *      A        B        C
 *      +--------+--------+--------+--------+--------+--------+
 *      ||||||||||||||||||         ||||||||||||||||||||||||||||
 *      +--------+--------+--------+--------+--------+--------+
 *      ^                          ^
 *      |                          |
 *      start                      |
 *      (1)                        |
 *                                 dummy
 *                                 (2)
 *
 *	process_vm_readv will return 2, i.e. pages A and B copied.
 *	We identify length of iov-C is more than 1 page, that is
 *	where this case differs from Case 2.
 *
 *	dummy-iov is introduced(2) as: {C+1,3}. dummy-iov can be
 *	directly placed at next page to failing page. This will copy
 *	remaining 3 pages from iov-C to userbuf. Finally create
 *	modified iov entry in aux_iov. Complete aux_iov look like:
 *
 *	aux_iov: {A,1}{B,1}{C+1,3}*
 *
 *
 *	Part 3.2:
 *		In between page of C is unmapped, let's say third
 *
 *      A        B        C
 *      +--------+--------+--------+--------+--------+--------+
 *      ||||||||||||||||||||||||||||||||||||         ||||||||||
 *      +--------+--------+--------+--------+--------+--------+
 *      ^                                            ^
 *      |                 |-----------------|        |
 *      start              partial_read_bytes        |
 *      (1)                                          |
 *                                                   dummy
 *                                                   (2)
 *
 *	process_vm_readv will return 4, i.e. pages A and B copied
 *	completely and first two pages of C are also copied.
 *
 *	Since, iov-C is not processed completely, we need to find
 *	"partial_read_byte" count to place out dummy-iov for
 *	remaining processing of iov-C. This function is performed by
 *	analyze_iov function.
 *
 *	dummy-iov will be(2): {C+3,1}. dummy-iov will be placed
 *	next to first failing address to process remaining iov-C.
 *	New entries in aux_iov will look like:
 *
 *	aux_iov: {A,1}{B,1}{C,2}*{C+3,1}*
 */

long handle_faulty_iov(int pid, struct iovec *riov, unsigned long faulty_index, struct iovec *bufvec,
		       struct iovec *aux_iov, unsigned long *aux_len)
{
	struct iovec dummy;
	ssize_t bytes_read;
	long final_read_cnt = 0;

	/* Handling Case 3-Part 3.2*/
	dummy.iov_base = riov[faulty_index].iov_base;
	dummy.iov_len = riov[faulty_index].iov_len;

	while (dummy.iov_len) {
		bytes_read = process_vm_readv(pid, bufvec, 1, &dummy, 1, 0);
		if (bytes_read == -1) {
			if (errno == ESRCH)
				return -errno;
			if (errno != EFAULT) {
				pr_perror("process_vm_readv failed while recovering faulty iov");
				return -errno;
			}
			/* Handling faulty page read in faulty iov */
			cnt_sub(CNT_PAGES_WRITTEN, 1);
			dummy.iov_base += PAGE_SIZE;
			dummy.iov_len -= PAGE_SIZE;
			continue;
		}

		/* A fault in the first iov can leave aux_iov empty. */
		if (*aux_len &&
		    aux_iov[*aux_len - 1].iov_base + aux_iov[*aux_len - 1].iov_len == dummy.iov_base)
			aux_iov[(*aux_len) - 1].iov_len += bytes_read;
		else {
			aux_iov[*aux_len].iov_base = dummy.iov_base;
			aux_iov[*aux_len].iov_len = bytes_read;
			(*aux_len) += 1;
		}

		dummy.iov_base += bytes_read;
		dummy.iov_len -= bytes_read;
		bufvec->iov_base += bytes_read;
		bufvec->iov_len -= bytes_read;
		final_read_cnt += bytes_read;
	}

	return final_read_cnt;
}

/*
 * This function will position start pointer to the latest
 * successfully read iov in iovec.
 */
static unsigned long analyze_iov(ssize_t bytes_read, struct iovec *riov, unsigned long *index, struct iovec *aux_iov,
				 unsigned long *aux_len)
{
	ssize_t processed_bytes = 0;

	/* correlating iovs with read bytes */
	while (processed_bytes < bytes_read) {
		processed_bytes += riov[*index].iov_len;
		aux_iov[*aux_len].iov_base = riov[*index].iov_base;
		aux_iov[*aux_len].iov_len = riov[*index].iov_len;

		(*aux_len) += 1;
		(*index) += 1;
	}

	/* handling partially processed faulty iov*/
	if (processed_bytes - bytes_read) {
		unsigned long partial_read_bytes = 0;

		(*index) -= 1;

		partial_read_bytes = riov[*index].iov_len - (processed_bytes - bytes_read);
		aux_iov[*aux_len - 1].iov_len = partial_read_bytes;
		riov[*index].iov_base += partial_read_bytes;
		riov[*index].iov_len -= partial_read_bytes;
	}

	return 0;
}

/*
 * This function iterates over complete ppb->iov entries and pass
 * them to process_vm_readv syscall.
 *
 * Since process_vm_readv returns count of successfully read bytes.
 * It does not point to iovec entry associated to last successful
 * byte read. The correlation between bytes read and corresponding
 * iovec is setup through analyze_iov function.
 *
 * If all iovecs are not processed in one go, it means there exists
 * some faulty iov entry(memory mapping modified after it was grabbed)
 * in iovec. process_vm_readv syscall stops at such faulty iov and
 * skip processing further any entry in iovec. This is handled by
 * handle_faulty_iov function.
 */
static long fill_userbuf(int pid, struct page_pipe_buf *ppb, struct iovec *bufvec, struct iovec *aux_iov,
			 unsigned long *aux_len)
{
	struct iovec *riov = ppb->iov;
	ssize_t bytes_read;
	unsigned long total_read = 0;
	unsigned long start = 0;

	while (start < ppb->nr_segs) {
		bytes_read = process_vm_readv(pid, bufvec, 1, &riov[start], ppb->nr_segs - start, 0);
		if (bytes_read == -1) {
			if (errno == ESRCH) {
				pr_debug("Target process PID:%d not found\n", pid);
				return -ESRCH;
			}
			if (errno != EFAULT) {
				pr_perror("process_vm_readv failed");
				return -errno;
			}
			/* Handling Case 1*/
			if (riov[start].iov_len == PAGE_SIZE) {
				cnt_sub(CNT_PAGES_WRITTEN, 1);
				start += 1;
				continue;
			}
			bytes_read = handle_faulty_iov(pid, riov, start, bufvec, aux_iov, aux_len);
			if (bytes_read < 0)
				return bytes_read;
			total_read += bytes_read;
			start += 1;
			continue;
		}

		if (bytes_read > 0) {
			if (analyze_iov(bytes_read, riov, &start, aux_iov, aux_len) < 0)
				return -1;
			bufvec->iov_base += bytes_read;
			bufvec->iov_len -= bytes_read;
			total_read += bytes_read;
		}
	}

	return total_read;
}

/*
 * This function is similar to page_xfer_dump_pages, instead it uses
 * auxiliary_iov array for pagemap generation.
 *
 * The entries of ppb->iov may mismatch with actual process mappings
 * present at time of pre-dump. Such entries need to be adjusted as per
 * the pages read by process_vm_readv syscall. These adjusted entries
 * along with unmodified entries are present in aux_iov array.
 */

int page_xfer_predump_pages(int pid, struct page_xfer *xfer, struct page_pipe *pp)
{
	struct page_pipe_buf *ppb;
	unsigned int cur_hole = 0, i;
	long ret, bytes_read;
	unsigned long userbuf_len;
	struct iovec bufvec;

	struct iovec *aux_iov;
	unsigned long aux_len;
	void *userbuf;

	userbuf_len = PIPE_MAX_BUFFER_SIZE;
	userbuf = mmap(NULL, userbuf_len, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	if (userbuf == MAP_FAILED) {
		pr_perror("Unable to mmap a buffer");
		return -1;
	}
	aux_iov = xmalloc(userbuf_len / PAGE_SIZE * sizeof(aux_iov[0]));
	if (!aux_iov)
		goto err;

	list_for_each_entry(ppb, &pp->bufs, l) {
		if (ppb->pipe_size * PAGE_SIZE > userbuf_len) {
			void *addr;

			addr = mremap(userbuf, userbuf_len, ppb->pipe_size * PAGE_SIZE, MREMAP_MAYMOVE);
			if (addr == MAP_FAILED) {
				pr_perror("Unable to mmap a buffer");
				goto err;
			}
			userbuf_len = ppb->pipe_size * PAGE_SIZE;
			userbuf = addr;
			addr = xrealloc(aux_iov, ppb->pipe_size * sizeof(aux_iov[0]));
			if (!addr)
				goto err;
			aux_iov = addr;
		}
		timing_start(TIME_MEMDUMP);

		aux_len = 0;
		bufvec.iov_len = userbuf_len;
		bufvec.iov_base = userbuf;

		bytes_read = fill_userbuf(pid, ppb, &bufvec, aux_iov, &aux_len);
		if (bytes_read == -ESRCH) {
			timing_stop(TIME_MEMDUMP);
			munmap(userbuf, userbuf_len);
			xfree(aux_iov);
			return 0;
		}
		if (bytes_read < 0)
			goto err;

		bufvec.iov_base = userbuf;
		bufvec.iov_len = bytes_read;
		ret = vmsplice(ppb->p[1], &bufvec, 1, SPLICE_F_NONBLOCK | SPLICE_F_GIFT);

		if (ret == -1 || ret != bytes_read) {
			pr_err("vmsplice: Failed to splice user buffer to pipe %ld\n", ret);
			goto err;
		}

		timing_stop(TIME_MEMDUMP);
		timing_start(TIME_MEMWRITE);

		/* generating pagemap */
		for (i = 0; i < aux_len; i++) {
			struct iovec iov = aux_iov[i];
			u32 flags;

			ret = dump_holes(xfer, pp, &cur_hole, iov.iov_base);
			if (ret)
				goto err;

			BUG_ON(iov.iov_base < (void *)xfer->offset);
			iov.iov_base -= xfer->offset;
			pr_debug("\t p %p - %p\n", iov.iov_base, iov.iov_base + iov.iov_len);

			flags = ppb_xfer_flags(xfer, ppb);
			xfer->force_raw = ppb->flags & PPB_FORCE_RAW;

			if (xfer->write_pagemap(xfer, &iov, flags))
				goto err;

			if (xfer->write_pages(xfer, ppb->p[0], iov.iov_len))
				goto err;
		}

		timing_stop(TIME_MEMWRITE);
	}

	munmap(userbuf, userbuf_len);
	xfree(aux_iov);
	timing_start(TIME_MEMWRITE);

	return dump_holes(xfer, pp, &cur_hole, NULL);
err:
	munmap(userbuf, userbuf_len);
	xfree(aux_iov);
	return -1;
}

int page_xfer_dump_pages(struct page_xfer *xfer, struct page_pipe *pp)
{
	struct page_pipe_buf *ppb;
	unsigned int cur_hole = 0;
	int ret;

	pr_debug("Transferring pages:\n");

	list_for_each_entry(ppb, &pp->bufs, l) {
		unsigned int i;

		pr_debug("\tbuf %lx/%d\n", ppb->pages_in, ppb->nr_segs);

		for (i = 0; i < ppb->nr_segs; i++) {
			struct iovec iov = ppb->iov[i];
			u32 flags;

			ret = dump_holes(xfer, pp, &cur_hole, iov.iov_base);
			if (ret)
				return ret;

			BUG_ON(iov.iov_base < (void *)xfer->offset);
			iov.iov_base -= xfer->offset;
			pr_debug("\tp %p - %p\n", iov.iov_base, iov.iov_base + iov.iov_len);

			flags = ppb_xfer_flags(xfer, ppb);
			xfer->force_raw = ppb->flags & PPB_FORCE_RAW;

			if (xfer->write_pagemap(xfer, &iov, flags))
				return -1;
			if ((flags & PE_PRESENT) && xfer->write_pages(xfer, ppb->p[0], iov.iov_len))
				return -1;
		}
	}

	return dump_holes(xfer, pp, &cur_hole, NULL);
}

/*
 * Return:
 *	 1 - if a parent image exists
 *	 0 - if a parent image doesn't exist
 *	-1 - in error cases
 */
int check_parent_local_xfer(int fd_type, unsigned long img_id)
{
	char path[PATH_MAX];
	struct stat st;
	int ret, pfd;

	if (open_parent(get_service_fd(IMG_FD_OFF), &pfd))
		return -1;
	if (pfd < 0)
		return 0;

	snprintf(path, sizeof(path), imgset_template[fd_type].fmt, img_id);
	ret = fstatat(pfd, path, &st, 0);
	if (ret == -1 && errno != ENOENT) {
		pr_perror("Unable to stat %s", path);
		close(pfd);
		return -1;
	}

	close(pfd);
	return (ret == 0);
}

/* page server */
static int page_server_check_parent(int sk, struct page_server_iov *pi)
{
	int type, ret;
	unsigned long id;

	type = decode_pm(pi->dst_id, &id);
	if (type == -1) {
		pr_err("Unknown pagemap type received\n");
		return -1;
	}

	ret = check_parent_local_xfer(type, id);
	if (ret < 0)
		return -1;

	if (send_full(sk, &ret, sizeof(ret), "page-server parent response")) {
		return -1;
	}

	return 0;
}

static int check_parent_server_xfer(int fd_type, unsigned long img_id)
{
	struct page_server_iov pi = {};
	int has_parent;

	pi.cmd = PS_IOV_PARENT;
	pi.dst_id = encode_pm(fd_type, img_id);

	if (send_psi(page_server_sk, &pi))
		return -1;

	tcp_nodelay(page_server_sk, true);

	if (recv_full(page_server_sk, &has_parent, sizeof(has_parent), "page-server parent response")) {
		return -1;
	}

	return has_parent;
}

int check_parent_page_xfer(int fd_type, unsigned long img_id)
{
	if (opts.use_page_server)
		return check_parent_server_xfer(fd_type, img_id);
	else
		return check_parent_local_xfer(fd_type, img_id);
}

struct page_xfer_job {
	u64 dst_id;
	int p[2];
	unsigned pipe_size;
	struct page_xfer loc_xfer;
};

static struct page_xfer_job cxfer = {
	.dst_id = ~0,
	.p = { -1, -1 },
};

static struct pipe_read_dest pipe_read_dest = {
	.p = { -1, -1 },
	.sink_fd = -1,
};

static void page_server_close(void)
{
	if (cxfer.dst_id != ~0ULL) {
		/* Make repeated/error-path cleanup harmless before closing resources. */
		cxfer.dst_id = ~0ULL;
		cxfer.loc_xfer.close(&cxfer.loc_xfer);
	}
	close_safe(&pipe_read_dest.sink_fd);
	close_safe(&pipe_read_dest.p[0]);
	close_safe(&pipe_read_dest.p[1]);
}

static int page_server_open(int sk, struct page_server_iov *pi)
{
	int type;
	unsigned long id;

	type = decode_pm(pi->dst_id, &id);
	if (type == -1) {
		pr_err("Unknown pagemap type received\n");
		return -1;
	}

	pr_info("Opening %d/%lu\n", type, id);

	page_server_close();

	/*
	 * The wire command, rather than the page-server's local options,
	 * determines how the payload is stored. PS_IOV_ADD_F uses the ordinary
	 * callbacks selected here; PS_IOV_ADD_F_COMPRESSED is handled directly
	 * by page_server_add_compressed().
	 */
	if (open_page_local_xfer(&cxfer.loc_xfer, type, id, false))
		return -1;

	cxfer.dst_id = pi->dst_id;

	if (sk >= 0) {
		char has_parent = !!cxfer.loc_xfer.parent;
		if (send_full(sk, &has_parent, sizeof(has_parent), "page-server open response")) {
			page_server_close();
			return -1;
		}
	}

	return 0;
}

static int prep_loc_xfer(struct page_server_iov *pi)
{
	if (cxfer.dst_id != pi->dst_id) {
		pr_warn("Deprecated IO w/o open\n");
		return page_server_open(-1, pi);
	} else
		return 0;
}

static int validate_page_server_iov(struct page_server_iov *pi, u32 flags)
{
	const u32 wire_flags = PE_PARENT | PE_LAZY | PE_PRESENT;

	/* PE_PAYLOAD_ALIGNED describes local image layout, never wire data. */
	if (flags & ~wire_flags) {
		pr_err("Invalid page-server flags %#x\n", flags);
		return -1;
	}
	/* A lazy-only entry intentionally has no local payload. Nothing does not. */
	if (!(flags & wire_flags)) {
		pr_err("Page-server entry has no storage or lazy state\n");
		return -1;
	}
	if ((flags & (PE_PRESENT | PE_PARENT)) == (PE_PRESENT | PE_PARENT)) {
		pr_err("Page-server entry cannot be present and inherited\n");
		return -1;
	}
	if (!pi->nr_pages || (pi->vaddr & (PAGE_SIZE - 1)) ||
	    pi->vaddr > ULONG_MAX || pi->nr_pages > SIZE_MAX / PAGE_SIZE ||
	    pi->nr_pages > (ULONG_MAX - (unsigned long)pi->vaddr) / PAGE_SIZE) {
		pr_err("Invalid page-server range %#" PRIx64 "+%" PRIu64 " pages\n", pi->vaddr, pi->nr_pages);
		return -1;
	}

	return 0;
}

/*
 * Receive pre-compressed pages from the network. The client sends
 * a uint32_t compressed_size followed by compressed_size bytes of
 * data for each page. Zero pages have compressed_size=0 with no
 * data. Pages stored raw have compressed_size=PAGE_SIZE.
 *
 * We write them directly to the local image without re-compressing.
 */
static int page_server_add_compressed(int sk, struct page_server_iov *pi, u32 flags)
{
	struct page_xfer *lxfer = &cxfer.loc_xfer;
	struct iovec iov;
	unsigned long i;
	uint32_t *compressed_size;
	uint64_t total_compressed_size = 0;
	bool all_raw = true;
	bool payload_started = false;

	if (validate_page_server_iov(pi, flags))
		return -1;
	pr_debug("Adding compressed %" PRIx64 " - %" PRIx64 "\n", pi->vaddr, pi->vaddr + pi->nr_pages * PAGE_SIZE);

	if (prep_loc_xfer(pi))
		return -1;

	psi2iovec(pi, &iov);

	if (!(flags & PE_PRESENT)) {
		/* Non-present pages: write pagemap immediately */
		if (write_pagemap_loc(lxfer, &iov, flags))
			return -1;
		return 0;
	}

	if (opts.auto_dedup && lxfer->parent != NULL) {
		int ret = dedup_one_iovec(lxfer->parent, encode_pointer(iov.iov_base), iov.iov_len);

		if (ret == -1) {
			pr_err("Auto-deduplication failed\n");
			return -1;
		}
	}

	compressed_size = xmalloc(pi->nr_pages * sizeof(uint32_t));
	if (!compressed_size)
		return -1;

	/* Receive per-page compressed data from the network */
	for (i = 0; i < pi->nr_pages; i++) {
		uint32_t cs;

		if (recv_full(sk, &cs, sizeof(cs), "compressed size")) {
			xfree(compressed_size);
			return -1;
		}

		if (cs > PAGE_SIZE) {
			pr_err("Invalid compressed size %u from network\n", cs);
			xfree(compressed_size);
			return -1;
		}

		compressed_size[i] = cs;
		total_compressed_size += cs;
		if (cs != PAGE_SIZE)
			all_raw = false;

		if (cs > 0) {
			char buf[PAGE_COMPRESSED_SIZE_BOUND];

			if (!payload_started) {
				payload_started = true;
				if (cs == PAGE_SIZE && align_pages_image_payload(lxfer, &flags)) {
					xfree(compressed_size);
					return -1;
				}
			}
			if (recv_full(sk, buf, cs, "compressed data")) {
				xfree(compressed_size);
				return -1;
			}

			if (write_pages_image_data(lxfer, buf, cs)) {
				xfree(compressed_size);
				return -1;
			}
		}
	}

	/* Write pagemap entry with compression metadata */
	{
		PagemapEntry pe = PAGEMAP_ENTRY__INIT;
		PagemapBlocks blocks = PAGEMAP_BLOCKS__INIT;

		pe.vaddr = encode_pointer(iov.iov_base);
		pe.nr_pages = pi->nr_pages;
		pe.has_flags = true;
		pe.flags = flags;
		pe.has_nr_pages = true;
		if (!all_raw) {
			blocks.block_sizes = compressed_size;
			blocks.n_block_sizes = pi->nr_pages;
			blocks.total_payload_size = total_compressed_size;
			blocks.pages_per_block = 1;
			pe.blocks = &blocks;
		}

		if (pb_write_one(lxfer->pmi, &pe, PB_PAGEMAP) < 0) {
			xfree(compressed_size);
			return -1;
		}
	}

	xfree(compressed_size);
	return 0;
}

/*
 * Receive pre-compressed multi-page blocks from the network
 * (PS_IOV_ADD_F_COMPRESSED_BLOCK or PS_IOV_ADD_F_COMPRESSED_DELTA).
 * The client sends a page_server_block_hdr, an optional delta_bitmap
 * ((nr_blocks+7)/8 bytes when @has_delta is true), followed by
 * [uint32_t cs][cs bytes] for each block. Zero blocks send cs=0 with no
 * payload; raw blocks send cs=cur_pages*PAGE_SIZE.
 */
static int page_server_add_compressed_block_common(int sk, struct page_server_iov *pi, u32 flags, bool has_delta)
{
	struct page_xfer *lxfer = &cxfer.loc_xfer;
	struct iovec iov;
	struct page_server_block_hdr hdr;
	unsigned long expected_blocks;
	uint32_t *block_sizes = NULL;
	uint8_t *delta_bitmap = NULL;
	size_t delta_bitmap_len = 0;
	char *buf = NULL;
	uint64_t total_compressed_size = 0;
	bool any_delta = false;
	bool all_raw = true;
	bool payload_started = false;
	uint32_t i;
	int ret = -1;

	if (validate_page_server_iov(pi, flags))
		return -1;
	pr_debug("Adding compressed blocks%s %" PRIx64 " - %" PRIx64 "\n",
		 has_delta ? " (delta)" : "",
		 pi->vaddr, pi->vaddr + pi->nr_pages * PAGE_SIZE);

	if (prep_loc_xfer(pi))
		return -1;

	psi2iovec(pi, &iov);

	if (!(flags & PE_PRESENT)) {
		if (write_pagemap_loc(lxfer, &iov, flags))
			return -1;
		return 0;
	}

	if (opts.auto_dedup && lxfer->parent != NULL && !has_delta) {
		if (dedup_one_iovec(lxfer->parent, encode_pointer(iov.iov_base), iov.iov_len) == -1) {
			pr_err("Auto-deduplication failed\n");
			return -1;
		}
	}

	if (recv_full(sk, &hdr, sizeof(hdr), "compressed block header"))
		return -1;

	if (hdr.pages_per_block == 0 || hdr.pages_per_block > MAX_BLOCK_PAGES) {
		pr_err("Invalid pages_per_block %u from network\n", hdr.pages_per_block);
		return -1;
	}

	expected_blocks = block_nr_blocks(pi->nr_pages, hdr.pages_per_block);
	if (hdr.nr_blocks == 0 || (unsigned long)hdr.nr_blocks != expected_blocks ||
	    (size_t)hdr.nr_blocks > SIZE_MAX / sizeof(uint32_t)) {
		pr_err("Invalid block count %u (expected %lu) from network\n", hdr.nr_blocks, expected_blocks);
		return -1;
	}

	block_sizes = xmalloc((size_t)hdr.nr_blocks * sizeof(uint32_t));
	buf = xmalloc((size_t)hdr.pages_per_block * PAGE_SIZE);
	if (!block_sizes || !buf)
		goto out;

	if (has_delta) {
		delta_bitmap_len = block_delta_bitmap_bytes(hdr.nr_blocks);
		delta_bitmap = xmalloc(delta_bitmap_len);
		if (!delta_bitmap)
			goto out;
		if (recv_full(sk, delta_bitmap, delta_bitmap_len, "compressed delta bitmap"))
			goto out;
		if (validate_delta_bitmap(delta_bitmap, delta_bitmap_len, hdr.nr_blocks))
			goto out;
		any_delta = delta_bitmap_has_any(delta_bitmap, delta_bitmap_len);
		if (any_delta)
			all_raw = false;
	}

	for (i = 0; i < hdr.nr_blocks; i++) {
		unsigned long pages_done = (unsigned long)i * hdr.pages_per_block;
		unsigned long pages_left = pi->nr_pages - pages_done;
		unsigned int cur_pages = pages_left < hdr.pages_per_block ? (unsigned int)pages_left :
									    hdr.pages_per_block;
		size_t block_bytes = (size_t)cur_pages * PAGE_SIZE;
		uint32_t cs;

		if (recv_full(sk, &cs, sizeof(cs), "compressed block size"))
			goto out;

		if (cs > block_bytes) {
			pr_err("Invalid compressed block size %u (max %zu) from network\n", cs, block_bytes);
			goto out;
		}

		block_sizes[i] = cs;
		total_compressed_size += cs;
		if (cs != block_bytes)
			all_raw = false;

		if (cs > 0) {
			if (!payload_started) {
				payload_started = true;
				if (cs == block_bytes && align_pages_image_payload(lxfer, &flags))
					goto out;
			}
			if (recv_full(sk, buf, cs, "compressed block data"))
				goto out;
			if (write_pages_image_data(lxfer, buf, cs))
				goto out;
		}
	}

	{
		PagemapEntry pe = PAGEMAP_ENTRY__INIT;
		PagemapBlocks blocks = PAGEMAP_BLOCKS__INIT;

		pe.vaddr = encode_pointer(iov.iov_base);
		pe.nr_pages = pi->nr_pages;
		pe.has_flags = true;
		pe.flags = flags;
		pe.has_nr_pages = true;
		if (!all_raw) {
			blocks.block_sizes = block_sizes;
			blocks.n_block_sizes = hdr.nr_blocks;
			blocks.total_payload_size = total_compressed_size;
			blocks.pages_per_block = hdr.pages_per_block;
			if (any_delta) {
				blocks.has_delta_bitmap = true;
				blocks.delta_bitmap.data = delta_bitmap;
				blocks.delta_bitmap.len = delta_bitmap_len;
			}
			pe.blocks = &blocks;
		}

		if (pb_write_one(lxfer->pmi, &pe, PB_PAGEMAP) < 0)
			goto out;
	}

	ret = 0;
out:
	xfree(delta_bitmap);
	xfree(buf);
	xfree(block_sizes);
	return ret;
}

static int page_server_add_compressed_block(int sk, struct page_server_iov *pi, u32 flags)
{
	return page_server_add_compressed_block_common(sk, pi, flags, false);
}

static int page_server_add_compressed_delta(int sk, struct page_server_iov *pi, u32 flags)
{
	return page_server_add_compressed_block_common(sk, pi, flags, true);
}

static int page_server_add(int sk, struct page_server_iov *pi, u32 flags)
{
	size_t len;
	struct page_xfer *lxfer = &cxfer.loc_xfer;
	struct iovec iov;

	if (validate_page_server_iov(pi, flags))
		return -1;
	pr_debug("Adding %" PRIx64 " - %" PRIx64 "\n",
		 pi->vaddr, pi->vaddr + pi->nr_pages * PAGE_SIZE);

	if (prep_loc_xfer(pi))
		return -1;

	psi2iovec(pi, &iov);
	/* PS_IOV_ADD_F always carries an ordinary, uncompressed payload. */
	if (write_pagemap_loc(lxfer, &iov, flags))
		return -1;

	if (!(flags & PE_PRESENT))
		return 0;

	len = iov.iov_len;
	while (len > 0) {
		ssize_t chunk;

		chunk = len;
		if (chunk > cxfer.pipe_size)
			chunk = cxfer.pipe_size;

		/*
		 * Splicing into a pipe may end up blocking if pipe is "full",
		 * and we need the SPLICE_F_NONBLOCK flag here. At the same time
		 * splicing from UNIX socket with this flag aborts splice with
		 * the EAGAIN if there's no data in it (TCP looks at the socket
		 * O_NONBLOCK flag _only_ and waits for data), so before doing
		 * the non-blocking splice we need to explicitly wait.
		 */

		if (sk_wait_data(sk) < 0) {
			pr_perror("Can't poll socket");
			return -1;
		}

		if (opts.tls) {
			if (tls_recv_data_to_fd(cxfer.p[1], chunk)) {
				pr_err("Can't read from socket\n");
				return -1;
			}
		} else {
			chunk = splice(sk, NULL, cxfer.p[1], NULL, chunk, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);

			if (chunk < 0) {
				pr_perror("Can't read from socket");
				return -1;
			}
			if (chunk == 0) {
				pr_err("A socket was closed unexpectedly\n");
				return -1;
			}
		}

		if (write_pages_loc(lxfer, cxfer.p[0], chunk))
			return -1;

		len -= chunk;
	}

	return 0;
}

static int page_server_get_pages(int sk, struct page_server_iov *pi)
{
	struct pstree_item *item;
	struct page_pipe *pp;
	unsigned long len, nr_pages;
	int ret;

	item = pstree_item_by_virt(pi->dst_id);
	pp = dmpi(item)->mem_pp;

	/* page_pipe_read() uses 'unsigned long *' but pi->nr_pages is u64.
	 * Use a temporary variable to fix the incompatible pointer type
	 * on 32-bit platforms (e.g. armv7). */
	nr_pages = pi->nr_pages;
	ret = page_pipe_read(pp, &pipe_read_dest, pi->vaddr, &nr_pages, PPB_LAZY);
	if (ret)
		return ret;

	/*
	 * The pi is reused for send_psi here, so .nr_pages, .vaddr and
	 * .dst_id all remain intact.
	 */

	pi->nr_pages = nr_pages;
	if (pi->nr_pages == 0) {
		pr_debug("no iovs found, zero pages\n");
		return -1;
	}

	pi->cmd = encode_ps_cmd(PS_IOV_ADD_F, PE_PRESENT);
	if (send_psi(sk, pi))
		return -1;

	len = pi->nr_pages * PAGE_SIZE;

	if (opts.tls) {
		if (tls_send_data_from_fd(pipe_read_dest.p[0], len))
			return -1;
	} else {
		ret = splice(pipe_read_dest.p[0], NULL, sk, NULL, len, SPLICE_F_MOVE);
		if (ret != len)
			return -1;
	}

	tcp_nodelay(sk, true);

	return 0;
}

/* Server-side multi-stream page-server RX and ordered reassembly */
struct ps_rx_frame {
	u64 seq_no;
	u64 dst_id;
	u64 vaddr;
	u64 nr_pages;
	u32 flags;
	u32 pages_per_block;
	u32 nr_blocks;
	u32 compressed;
	u64 payload_bytes;
	char *payload;
};

struct ps_rx_slot {
	bool occupied;
	struct ps_rx_frame frame;
};

struct ps_rx_stream {
	int sk;
	struct tls_conn *tls;
	pthread_t tid;
	bool started;
	unsigned int id;
};

struct ps_rx_state {
	bool active;
	unsigned int nr_streams;
	struct ps_rx_stream streams[PS_MAX_STREAMS];

	pthread_mutex_t lock;
	pthread_cond_t cond_slot_free;
	pthread_cond_t cond_commit_done;

	struct ps_rx_slot slots[PS_REORDER_WINDOW];
	u64 next_commit_seq;
	bool committing;
	bool failed;
};

static struct ps_rx_state ps_rx;

static void ps_rx_mark_failed_locked(void)
{
	unsigned int j;

	if (ps_rx.failed)
		return;
	ps_rx.failed = true;
	for (j = 0; j < ps_rx.nr_streams; j++) {
		if (ps_rx.streams[j].sk >= 0)
			shutdown(ps_rx.streams[j].sk, SHUT_RDWR);
	}
	pthread_cond_broadcast(&ps_rx.cond_slot_free);
	pthread_cond_broadcast(&ps_rx.cond_commit_done);
}

static int ps_rx_commit_frame(const struct ps_rx_frame *f)
{
	struct page_xfer *lxfer = &cxfer.loc_xfer;
	struct page_server_iov pi = {
		.nr_pages = f->nr_pages,
		.vaddr = f->vaddr,
		.dst_id = f->dst_id,
	};
	struct iovec iov;
	u32 flags = f->flags;

	if (prep_loc_xfer(&pi))
		return -1;

	psi2iovec(&pi, &iov);

	if (f->compressed == PS_FRAME_COMPRESSED_NONE) {
		if (write_pagemap_loc(lxfer, &iov, flags))
			return -1;
		if (write_pages_image_data(lxfer, f->payload, f->payload_bytes))
			return -1;
		return 0;
	}

	/* PS_FRAME_COMPRESSED_LZ4 or PS_FRAME_COMPRESSED_LZ4_DELTA */
	{
		bool has_delta = (f->compressed == PS_FRAME_COMPRESSED_LZ4_DELTA);
		size_t sizes_bytes = (size_t)f->nr_blocks * sizeof(uint32_t);
		size_t bmap_bytes = has_delta ? block_delta_bitmap_bytes(f->nr_blocks) : 0;
		size_t meta_bytes = sizes_bytes + bmap_bytes;
		uint32_t *block_sizes = (uint32_t *)f->payload;
		uint8_t *delta_bitmap = has_delta ? (uint8_t *)(f->payload + sizes_bytes) : NULL;
		const char *data_ptr = f->payload + meta_bytes;
		uint64_t total_compressed = 0;
		bool any_delta = false;
		bool all_raw = true;
		bool payload_started = false;
		uint32_t i;

		if (has_delta) {
			if (validate_delta_bitmap(delta_bitmap, bmap_bytes, f->nr_blocks))
				return -1;
			any_delta = delta_bitmap_has_any(delta_bitmap, bmap_bytes);
			if (any_delta)
				all_raw = false;
		}

		if (opts.auto_dedup && lxfer->parent != NULL && !has_delta) {
			if (dedup_one_iovec(lxfer->parent, encode_pointer(iov.iov_base), iov.iov_len) == -1) {
				pr_err("Auto-deduplication failed\n");
				return -1;
			}
		}

		for (i = 0; i < f->nr_blocks; i++) {
			unsigned long pages_done = (unsigned long)i * f->pages_per_block;
			unsigned long pages_left = f->nr_pages - pages_done;
			unsigned int cur_pages = pages_left < f->pages_per_block ? (unsigned int)pages_left :
										   f->pages_per_block;
			size_t block_bytes = (size_t)cur_pages * PAGE_SIZE;
			uint32_t cs = block_sizes[i];

			if (cs > block_bytes) {
				pr_err("Invalid multi-stream compressed block size %u (max %zu)\n", cs, block_bytes);
				return -1;
			}
			if (cs != block_bytes)
				all_raw = false;
			if (cs > 0 && !payload_started) {
				payload_started = true;
				if (cs == block_bytes && align_pages_image_payload(lxfer, &flags))
					return -1;
			}
			total_compressed += cs;
		}

		if (total_compressed != f->payload_bytes - meta_bytes) {
			pr_err("Multi-stream compressed payload mismatch: sum=%" PRIu64 " wire=%" PRIu64 "\n",
			       total_compressed, f->payload_bytes - meta_bytes);
			return -1;
		}

		if (total_compressed > 0 && write_pages_image_data(lxfer, data_ptr, (size_t)total_compressed))
			return -1;

		{
			PagemapEntry pe = PAGEMAP_ENTRY__INIT;
			PagemapBlocks blocks = PAGEMAP_BLOCKS__INIT;

			pe.vaddr = encode_pointer(iov.iov_base);
			pe.nr_pages = f->nr_pages;
			pe.has_flags = true;
			pe.flags = flags;
			pe.has_nr_pages = true;
			if (!all_raw) {
				blocks.block_sizes = block_sizes;
				blocks.n_block_sizes = f->nr_blocks;
				blocks.total_payload_size = total_compressed;
				blocks.pages_per_block = f->pages_per_block;
				if (any_delta) {
					blocks.has_delta_bitmap = true;
					blocks.delta_bitmap.data = delta_bitmap;
					blocks.delta_bitmap.len = bmap_bytes;
				}
				pe.blocks = &blocks;
			}

			if (pb_write_one(lxfer->pmi, &pe, PB_PAGEMAP) < 0)
				return -1;
		}
	}

	return 0;
}

static int ps_rx_validate_hdr(const struct ps_data_frame_hdr *hdr)
{
	struct page_server_iov pi = {
		.nr_pages = hdr->nr_pages,
		.vaddr = hdr->vaddr,
		.dst_id = hdr->dst_id,
	};

	if (!(hdr->flags & PE_PRESENT)) {
		pr_err("Multi-stream data frame missing PE_PRESENT flag\n");
		return -1;
	}
	if (validate_page_server_iov(&pi, hdr->flags))
		return -1;
	if (hdr->payload_bytes > PS_DATA_FRAME_MAX_PAYLOAD) {
		pr_err("Multi-stream data frame payload %" PRIu64 " exceeds cap\n", hdr->payload_bytes);
		return -1;
	}

	if (hdr->compressed == PS_FRAME_COMPRESSED_NONE) {
		if (hdr->payload_bytes != hdr->nr_pages * PAGE_SIZE) {
			pr_err("Uncompressed frame payload size mismatch\n");
			return -1;
		}
		return 0;
	}

	if (hdr->compressed == PS_FRAME_COMPRESSED_LZ4 ||
	    hdr->compressed == PS_FRAME_COMPRESSED_LZ4_DELTA) {
		unsigned long expected_blocks;
		size_t meta_bytes;

		if (hdr->pages_per_block == 0 || hdr->pages_per_block > MAX_BLOCK_PAGES) {
			pr_err("Invalid multi-stream pages_per_block %u\n", hdr->pages_per_block);
			return -1;
		}
		expected_blocks = block_nr_blocks(hdr->nr_pages, hdr->pages_per_block);
		if (hdr->nr_blocks == 0 || (unsigned long)hdr->nr_blocks != expected_blocks) {
			pr_err("Invalid multi-stream block count %u (expected %lu)\n",
			       hdr->nr_blocks, expected_blocks);
			return -1;
		}
		meta_bytes = (size_t)hdr->nr_blocks * sizeof(uint32_t);
		if (hdr->compressed == PS_FRAME_COMPRESSED_LZ4_DELTA)
			meta_bytes += block_delta_bitmap_bytes(hdr->nr_blocks);
		if (hdr->payload_bytes < meta_bytes) {
			pr_err("Multi-stream compressed payload too short for block metadata\n");
			return -1;
		}
		return 0;
	}

	pr_err("Unknown multi-stream frame compression type %u\n", hdr->compressed);
	return -1;
}

static void *ps_rx_worker(void *arg)
{
	struct ps_rx_stream *st = arg;

	for (;;) {
		struct ps_data_frame_hdr hdr;
		struct ps_rx_frame frame;
		char *payload = NULL;
		struct ps_rx_slot *slot;

		if (stream_recv_full(st->sk, st->tls, &hdr, sizeof(hdr), "data frame header")) {
			pthread_mutex_lock(&ps_rx.lock);
			ps_rx_mark_failed_locked();
			pthread_mutex_unlock(&ps_rx.lock);
			break;
		}

		if (hdr.seq_no == PS_DATA_SEQ_EOF)
			break;

		if (ps_rx_validate_hdr(&hdr)) {
			pthread_mutex_lock(&ps_rx.lock);
			ps_rx_mark_failed_locked();
			pthread_mutex_unlock(&ps_rx.lock);
			break;
		}

		if (hdr.payload_bytes > 0) {
			payload = xmalloc(hdr.payload_bytes);
			if (!payload) {
				pthread_mutex_lock(&ps_rx.lock);
				ps_rx_mark_failed_locked();
				pthread_mutex_unlock(&ps_rx.lock);
				break;
			}
			if (stream_recv_full(st->sk, st->tls, payload, hdr.payload_bytes, "data frame payload")) {
				xfree(payload);
				pthread_mutex_lock(&ps_rx.lock);
				ps_rx_mark_failed_locked();
				pthread_mutex_unlock(&ps_rx.lock);
				break;
			}
		}

		frame.seq_no = hdr.seq_no;
		frame.dst_id = hdr.dst_id;
		frame.vaddr = hdr.vaddr;
		frame.nr_pages = hdr.nr_pages;
		frame.flags = hdr.flags;
		frame.pages_per_block = hdr.pages_per_block;
		frame.nr_blocks = hdr.nr_blocks;
		frame.compressed = hdr.compressed;
		frame.payload_bytes = hdr.payload_bytes;
		frame.payload = payload;

		pthread_mutex_lock(&ps_rx.lock);
		while (!ps_rx.failed && frame.seq_no >= ps_rx.next_commit_seq + PS_REORDER_WINDOW)
			pthread_cond_wait(&ps_rx.cond_slot_free, &ps_rx.lock);

		if (ps_rx.failed) {
			pthread_mutex_unlock(&ps_rx.lock);
			xfree(frame.payload);
			break;
		}

		if (frame.seq_no < ps_rx.next_commit_seq) {
			pr_err("Duplicate or stale sequence number %" PRIu64 " (expected >= %" PRIu64 ")\n",
			       frame.seq_no, ps_rx.next_commit_seq);
			ps_rx_mark_failed_locked();
			pthread_mutex_unlock(&ps_rx.lock);
			xfree(frame.payload);
			break;
		}

		slot = &ps_rx.slots[frame.seq_no % PS_REORDER_WINDOW];
		if (slot->occupied) {
			pr_err("Duplicate sequence number %" PRIu64 " in reorder window\n", frame.seq_no);
			ps_rx_mark_failed_locked();
			pthread_mutex_unlock(&ps_rx.lock);
			xfree(frame.payload);
			break;
		}

		slot->frame = frame;
		slot->occupied = true;

		if (!ps_rx.committing) {
			ps_rx.committing = true;
			while (!ps_rx.failed) {
				struct ps_rx_slot *cur = &ps_rx.slots[ps_rx.next_commit_seq % PS_REORDER_WINDOW];
				struct ps_rx_frame to_commit;

				if (!cur->occupied || cur->frame.seq_no != ps_rx.next_commit_seq)
					break;
				to_commit = cur->frame;
				cur->occupied = false;
				pthread_mutex_unlock(&ps_rx.lock);

				if (ps_rx_commit_frame(&to_commit)) {
					xfree(to_commit.payload);
					pthread_mutex_lock(&ps_rx.lock);
					ps_rx_mark_failed_locked();
					break;
				}
				xfree(to_commit.payload);

				pthread_mutex_lock(&ps_rx.lock);
				ps_rx.next_commit_seq++;
				pthread_cond_broadcast(&ps_rx.cond_slot_free);
				pthread_cond_broadcast(&ps_rx.cond_commit_done);
			}
			ps_rx.committing = false;
			if (ps_rx.failed) {
				pthread_cond_broadcast(&ps_rx.cond_slot_free);
				pthread_cond_broadcast(&ps_rx.cond_commit_done);
			}
		}

		pthread_mutex_unlock(&ps_rx.lock);
	}

	return NULL;
}

static int ps_rx_shutdown(bool abort_mode)
{
	unsigned int i;
	bool had_error;

	if (!ps_rx.active)
		return 0;

	if (abort_mode) {
		pthread_mutex_lock(&ps_rx.lock);
		ps_rx_mark_failed_locked();
		pthread_mutex_unlock(&ps_rx.lock);
	}

	for (i = 0; i < ps_rx.nr_streams; i++) {
		if (ps_rx.streams[i].started) {
			pthread_join(ps_rx.streams[i].tid, NULL);
			ps_rx.streams[i].started = false;
		}
	}

	had_error = ps_rx.failed;

	for (i = 0; i < PS_REORDER_WINDOW; i++) {
		if (ps_rx.slots[i].occupied) {
			xfree(ps_rx.slots[i].frame.payload);
			ps_rx.slots[i].frame.payload = NULL;
			ps_rx.slots[i].occupied = false;
		}
	}

	for (i = 0; i < ps_rx.nr_streams; i++) {
		tls_conn_terminate(ps_rx.streams[i].tls, had_error);
		ps_rx.streams[i].tls = NULL;
		close_safe(&ps_rx.streams[i].sk);
	}

	pthread_cond_destroy(&ps_rx.cond_commit_done);
	pthread_cond_destroy(&ps_rx.cond_slot_free);
	pthread_mutex_destroy(&ps_rx.lock);
	ps_rx.active = false;

	return had_error ? -1 : 0;
}

static int page_server_streams_init(int sk, int *listen_sk, struct page_server_iov *pi, bool receiving_pages)
{
	u64 nr_streams = pi->nr_pages;
	u64 session_id = pi->vaddr;
	int32_t ack = -1, ready = -1;
	bool seen[PS_MAX_STREAMS];
	unsigned int i;

	if (!receiving_pages || *listen_sk < 0 || ps_rx.active ||
	    nr_streams < 2 || nr_streams > PS_MAX_STREAMS || !session_id) {
		pr_err("Invalid PS_IOV_STREAMS_INIT request (streams=%" PRIu64 ", listen_sk=%d)\n",
		       nr_streams, *listen_sk);
		(void)send_full(sk, &ack, sizeof(ack), "streams init nack");
		return -1;
	}

	ack = 0;
	if (send_full(sk, &ack, sizeof(ack), "streams init ack"))
		return -1;

	memset(&ps_rx, 0, sizeof(ps_rx));
	memset(seen, 0, sizeof(seen));
	ps_rx.nr_streams = (unsigned int)nr_streams;
	for (i = 0; i < PS_MAX_STREAMS; i++)
		ps_rx.streams[i].sk = -1;

	pthread_mutex_init(&ps_rx.lock, NULL);
	pthread_cond_init(&ps_rx.cond_slot_free, NULL);
	pthread_cond_init(&ps_rx.cond_commit_done, NULL);
	ps_rx.active = true;

	for (i = 0; i < ps_rx.nr_streams; i++) {
		struct sockaddr_storage caddr;
		socklen_t clen = sizeof(caddr);
		struct ps_stream_hello hello;
		struct tls_conn *tconn = NULL;
		int dsk;

		do {
			dsk = accept(*listen_sk, (struct sockaddr *)&caddr, &clen);
		} while (dsk < 0 && errno == EINTR);
		if (dsk < 0) {
			pr_perror("Can't accept multi-stream data connection %u", i);
			goto err_abort;
		}

		if (opts.tls) {
			tconn = tls_conn_init(dsk, true);
			if (!tconn) {
				close(dsk);
				goto err_abort;
			}
		}

		if (stream_recv_full(dsk, tconn, &hello, sizeof(hello), "stream hello")) {
			tls_conn_terminate(tconn, true);
			close(dsk);
			goto err_abort;
		}

		if (hello.magic != PS_STREAM_MAGIC || hello.version != PS_STREAM_VERSION ||
		    hello.session_id != session_id || hello.stream_id >= ps_rx.nr_streams ||
		    seen[hello.stream_id]) {
			pr_err("Invalid stream hello (magic=%#x ver=%u id=%u)\n",
			       hello.magic, hello.version, hello.stream_id);
			tls_conn_terminate(tconn, true);
			close(dsk);
			goto err_abort;
		}

		seen[hello.stream_id] = true;
		ps_rx.streams[hello.stream_id].sk = dsk;
		ps_rx.streams[hello.stream_id].tls = tconn;
		ps_rx.streams[hello.stream_id].id = hello.stream_id;
	}

	close_safe(listen_sk);

	for (i = 0; i < ps_rx.nr_streams; i++) {
		if (ps_spawn_worker(&ps_rx.streams[i].tid, ps_rx_worker, &ps_rx.streams[i]))
			goto err_abort;
		ps_rx.streams[i].started = true;
	}

	ready = 0;
	if (send_full(sk, &ready, sizeof(ready), "streams ready"))
		goto err_abort;

	pr_info("Accepted %u parallel page-server data streams\n", ps_rx.nr_streams);
	return 0;

err_abort:
	ps_rx_shutdown(true);
	(void)send_full(sk, &ready, sizeof(ready), "streams ready error");
	return -1;
}

static int page_server_streams_sync(int sk, struct page_server_iov *pi)
{
	u64 target_seq = pi->nr_pages;
	int32_t status = -1;

	if (!ps_rx.active) {
		pr_err("PS_IOV_STREAMS_SYNC received without active streams\n");
		(void)send_full(sk, &status, sizeof(status), "streams sync error");
		return -1;
	}

	pthread_mutex_lock(&ps_rx.lock);
	while (!ps_rx.failed && ps_rx.next_commit_seq < target_seq)
		pthread_cond_wait(&ps_rx.cond_commit_done, &ps_rx.lock);
	status = ps_rx.failed ? -1 : 0;
	pthread_mutex_unlock(&ps_rx.lock);

	if (send_full(sk, &status, sizeof(status), "streams sync status"))
		return -1;

	return status == 0 ? 0 : -1;
}

static int page_server_serve(int sk, int listen_sk)
{
	int ret = -1;
	int pipe_size;
	bool flushed = false;
	bool receiving_pages = !opts.lazy_pages;

	if (receiving_pages) {
		/*
		 * This socket only accepts data except one thing -- it
		 * writes back the has_parent bit from time to time, so
		 * make it NODELAY all the time.
		 */
		tcp_nodelay(sk, true);

		if (pipe(cxfer.p)) {
			pr_perror("Can't make pipe for xfer");
			close_safe(&listen_sk);
			close(sk);
			return -1;
		}

		pipe_size = fcntl(cxfer.p[0], F_GETPIPE_SZ, 0);
		if (pipe_size < 0) {
			pr_perror("Can't get page-server transfer pipe size");
			close_safe(&cxfer.p[0]);
			close_safe(&cxfer.p[1]);
			close_safe(&listen_sk);
			close(sk);
			return -1;
		}
		cxfer.pipe_size = pipe_size;
		pr_debug("Created xfer pipe size %u\n", cxfer.pipe_size);
	} else {
		if (pipe_read_dest_init(&pipe_read_dest)) {
			page_server_close();
			close_safe(&listen_sk);
			close(sk);
			return -1;
		}
		tcp_cork(sk, true);
	}

	while (1) {
		struct page_server_iov pi;
		u32 cmd;

		ret = recv_full_or_eof(sk, &pi, sizeof(pi), "page-server command");
		if (ret <= 0)
			break;

		flushed = false;
		cmd = decode_ps_cmd(pi.cmd);

		switch (cmd) {
		case PS_IOV_STREAMS_INIT:
			ret = page_server_streams_init(sk, &listen_sk, &pi, receiving_pages);
			break;
		case PS_IOV_STREAMS_SYNC:
			ret = page_server_streams_sync(sk, &pi);
			break;
		case PS_IOV_OPEN:
			ret = page_server_open(-1, &pi);
			break;
		case PS_IOV_OPEN2:
			ret = page_server_open(sk, &pi);
			break;
		case PS_IOV_PARENT:
			ret = page_server_check_parent(sk, &pi);
			break;
		case PS_IOV_ADD_F_COMPRESSED: {
			u32 flags = decode_ps_flags(pi.cmd);

			ret = page_server_add_compressed(sk, &pi, flags);
			break;
		}
		case PS_IOV_ADD_F_COMPRESSED_BLOCK: {
			u32 flags = decode_ps_flags(pi.cmd);

			ret = page_server_add_compressed_block(sk, &pi, flags);
			break;
		}
		case PS_IOV_ADD_F_COMPRESSED_DELTA: {
			u32 flags = decode_ps_flags(pi.cmd);

			ret = page_server_add_compressed_delta(sk, &pi, flags);
			break;
		}
		case PS_IOV_ADD_F:
		case PS_IOV_ADD:
		case PS_IOV_HOLE: {
			u32 flags;

			if (likely(cmd == PS_IOV_ADD_F))
				flags = decode_ps_flags(pi.cmd);
			else if (cmd == PS_IOV_ADD)
				flags = PE_PRESENT;
			else /* PS_IOV_HOLE */
				flags = PE_PARENT;

			ret = page_server_add(sk, &pi, flags);
			break;
		}
		case PS_IOV_CLOSE:
		case PS_IOV_FORCE_CLOSE: {
			int32_t status = 0;

			ret = 0;
			if (ps_rx.active && ps_rx_shutdown(false)) {
				status = -1;
				ret = -1;
			}

			/*
			 * An answer must be sent back to inform another side,
			 * that all data were received
			 */
			if (send_full(sk, &status, sizeof(status), "page-server final status")) {
				ret = -1;
			}

			flushed = (status == 0);
			break;
		}
		case PS_IOV_GET:
			ret = page_server_get_pages(sk, &pi);
			break;
		default:
			pr_err("Unknown command %u\n", pi.cmd);
			ret = -1;
			break;
		}

		if (ret)
			break;
		if (pi.cmd == PS_IOV_CLOSE || pi.cmd == PS_IOV_FORCE_CLOSE)
			break;
	}

	if (ps_rx.active && ps_rx_shutdown(true))
		ret = -1;

	close_safe(&listen_sk);

	if (receiving_pages && !ret && !flushed) {
		pr_err("The data were not flushed\n");
		ret = -1;
	}

	tls_terminate_session(ret != 0);

	if (ret == 0 && opts.ps_socket == -1) {
		char c;

		/*
		 * Wait when a remote side closes the connection
		 * to avoid TIME_WAIT bucket
		 */
		if (read(sk, &c, sizeof(c)) != 0) {
			pr_perror("Unexpected data");
			ret = -1;
		}
	}

	page_server_close();
	if (receiving_pages) {
		close_safe(&cxfer.p[0]);
		close_safe(&cxfer.p[1]);
	}

	pr_info("Session over\n");

	close(sk);
	return ret;
}

/* Match the restore batch cap; individual reads are aligned below. */
#define PAGE_SERVER_DECODE_BUFFER_SIZE (32UL << 20)

static bool page_read_requires_buffered_copy(const struct page_read *pr)
{
	int i;

	/* splice(2) is not portable for O_DIRECT input descriptors. */
	if (pr->use_direct)
		return true;

	for (i = 0; i < pr->nr_pmes; i++)
		if (pagemap_present(pr->pmes[i]) &&
		    (pr->pmes[i]->blocks ||
		     pagemap_payload_aligned(pr->pmes[i])))
			return true;

	return false;
}

static int splice_page_pipe(struct page_read *pr, struct page_pipe *pp)
{
	struct page_pipe_buf *ppb;
	int fd = img_raw_fd(pr->pi);
	int i;

	if (fd < 0) {
		pr_err("Failed getting pages image fd\n");
		return -1;
	}

	list_for_each_entry(ppb, &pp->bufs, l) {
		for (i = 0; i < ppb->nr_segs; i++) {
			size_t left = ppb->iov[i].iov_len;

			while (left) {
				ssize_t ret = splice(fd, NULL, ppb->p[1], NULL, left, SPLICE_F_MOVE);

				if (ret < 0) {
					if (errno == EINTR)
						continue;
					pr_perror("Splice from pages image failed");
					return -1;
				}
				if (!ret) {
					pr_err("Pages image ended while filling page pipe\n");
					return -1;
				}
				left -= ret;
			}
		}
	}

	return 0;
}

static int decode_page_pipe(struct page_read *pr, struct page_pipe *pp)
{
	const size_t buffer_size = max((size_t)PAGE_SIZE, (size_t)PAGE_SERVER_DECODE_BUFFER_SIZE);
	const unsigned long buffer_pages = buffer_size / PAGE_SIZE;
	struct page_pipe_buf *ppb;
	void *buf = NULL;
	int i, ret;

	ret = posix_memalign(&buf, PAGE_SIZE, buffer_size);
	if (ret) {
		pr_err("Failed to allocate page-pipe decode buffer: %s\n", strerror(ret));
		return -1;
	}

	pr->reset(pr);
	list_for_each_entry(ppb, &pp->bufs, l) {
		for (i = 0; i < ppb->nr_segs; i++) {
			struct iovec iov = ppb->iov[i];
			unsigned long vaddr = encode_pointer(iov.iov_base);
			unsigned long nr_pages = iov.iov_len / PAGE_SIZE;
			unsigned long pages_done = 0;

			if (iov.iov_len % PAGE_SIZE) {
				pr_err("Unaligned page-pipe iovec length %zu\n", iov.iov_len);
				goto err;
			}

			while (pages_done < nr_pages) {
				unsigned int block_pages;
				unsigned long entry_pages;
				unsigned long read_pages;
				unsigned long page_vaddr = vaddr + pages_done * PAGE_SIZE;

				ret = pr->seek_pagemap(pr, page_vaddr);
				if (ret <= 0 || !pr->pe || pagemap_in_parent(pr->pe)) {
					pr_err("Missing local page at %#lx while filling page pipe\n", page_vaddr);
					goto err;
				}

				entry_pages = pr->pe->nr_pages - ((page_vaddr - pr->pe->vaddr) / PAGE_SIZE);
				read_pages = entry_pages;
				read_pages = min(read_pages, nr_pages - pages_done);
				block_pages = pagemap_block_pages(pr->pe);
				if (read_pages > buffer_pages ||
				    (block_pages > 1 && read_pages == buffer_pages &&
				     entry_pages > read_pages)) {
					unsigned long batch_pages = buffer_pages;

					/*
					 * Block sizes are arbitrary page multiples, so a fixed
					 * 32 MiB buffer is not divisible by all of them.  End a
					 * bounded chunk on a block boundary; otherwise the next
					 * chunk falls back to synchronous partial decompression.
					 */
					if (block_pages > 1)
						batch_pages = pagemap_align_down(pr->pe, batch_pages);
					if (!batch_pages) {
						pr_err("Compression block %u exceeds page-server decode buffer\n",
						       block_pages);
						goto err;
					}
					read_pages = batch_pages;
				}
				ret = pr->read_pages(pr, page_vaddr, read_pages, buf, PR_ASYNC);
				if (ret < 0)
					goto err;
				if (pr->sync(pr))
					goto err;

				if (write_fd_full(ppb->p[1], buf, read_pages * PAGE_SIZE)) {
					pr_err("Failed writing decoded pages to page pipe\n");
					goto err;
				}
				pages_done += read_pages;
			}
		}
	}

	xfree(buf);
	return 0;

err:
	xfree(buf);
	return -1;
}

static int fill_page_pipe(struct page_read *pr, struct page_pipe *pp)
{
	unsigned long i;
	int ret;

	pr->reset(pr);

	while (pr->advance(pr)) {
		unsigned long vaddr = pr->pe->vaddr;

		for (i = 0; i < pr->pe->nr_pages; i++, vaddr += PAGE_SIZE) {
			if (pagemap_in_parent(pr->pe))
				ret = page_pipe_add_hole(pp, vaddr, PP_HOLE_PARENT);
			else
				ret = page_pipe_add_page(pp, vaddr, pagemap_lazy(pr->pe) ? PPB_LAZY : 0);
			if (ret) {
				pr_err("Failed adding page at %lx\n", vaddr);
				return -1;
			}
		}
	}

	/*
	 * Ordinary page images retain the original zero-copy send path. A page
	 * image with compression metadata needs the page reader to synthesize
	 * zero blocks, copy raw fallbacks, and decode LZ4 blocks.
	 */
	if (page_read_requires_buffered_copy(pr))
		ret = decode_page_pipe(pr, pp);
	else
		ret = splice_page_pipe(pr, pp);
	if (ret)
		return ret;

	debug_show_page_pipe(pp);

	return 0;
}

static int page_pipe_from_pagemap(struct page_pipe **pp, int pid)
{
	struct page_read pr;
	unsigned long nr_pages = 0;
	int ret = -1;

	if (open_page_read(pid, &pr, PR_TASK) <= 0) {
		pr_err("Failed to open page read for %d\n", pid);
		return -1;
	}
	/* Building the serving pipe must not modify the source image on failure. */
	page_read_disable_dedup(&pr);

	while (pr.advance(&pr))
		if (pagemap_present(pr.pe))
			nr_pages += pr.pe->nr_pages;

	*pp = create_page_pipe(nr_pages, NULL, 0);
	if (!*pp) {
		pr_err("Cannot create page pipe for %d\n", pid);
		goto err;
	}

	if (fill_page_pipe(&pr, *pp))
		goto err_pp;

	ret = 0;
err:
	pr.close(&pr);
	return ret;
err_pp:
	destroy_page_pipe(*pp);
	*pp = NULL;
	goto err;
}

static int page_server_init_send(void)
{
	struct pstree_item *pi;
	struct page_pipe *pp;

	BUILD_BUG_ON(sizeof(struct dmp_info) > sizeof(struct rst_info));

	if (prepare_dummy_pstree())
		return -1;

	for_each_pstree_item(pi) {
		if (prepare_dummy_task_state(pi))
			return -1;

		if (!task_alive(pi))
			continue;

		if (page_pipe_from_pagemap(&pp, vpid(pi))) {
			pr_err("%d: failed to open page-read\n", vpid(pi));
			return -1;
		}

		/*
		 * prepare_dummy_pstree presumes 'restore' behaviour,
		 * but page_server_get_pages uses dmpi() to get access
		 * to the page-pipe, so we are faking it here.
		 */
		memset(rsti(pi), 0, sizeof(struct rst_info));
		dmpi(pi)->mem_pp = pp;
	}

	return 0;
}

int cr_page_server(bool daemon_mode, bool lazy_dump, int cfd)
{
	int ask = -1;
	int sk = -1;
	int ret;

	if (init_stats(DUMP_STATS))
		return -1;

	if (!opts.lazy_pages)
		up_page_ids_base();
	else if (!lazy_dump)
		if (page_server_init_send())
			return -1;

	if (opts.ps_socket != -1) {
		ask = opts.ps_socket;
		pr_info("Reusing ps socket %d\n", ask);
		goto no_server;
	}

	sk = setup_tcp_server("page", opts.addr, &opts.port);
	if (sk == -1)
		return -1;
no_server:

	if (!daemon_mode && cfd >= 0) {
		struct ps_info info = { .pid = getpid(), .port = opts.port };
		int count;

		count = write(cfd, &info, sizeof(info));
		close_safe(&cfd);
		if (count != sizeof(info)) {
			pr_perror("Unable to write ps_info");
			exit(1);
		}
	}

	if (!opts.lazy_pages && opts.ps_socket == -1) {
		ret = run_tcp_server_keep_listen(daemon_mode, &ask, cfd, sk);
	} else {
		ret = run_tcp_server(daemon_mode, &ask, cfd, sk);
		sk = -1;
	}
	if (ret != 0)
		return ret > 0 ? 0 : -1;

	if (tls_x509_init(ask, true)) {
		close_safe(&sk);
		close_safe(&ask);
		return -1;
	}

	if (ask >= 0)
		ret = page_server_serve(ask, sk);
	else
		close_safe(&sk);

	if (daemon_mode)
		exit(ret);

	return ret;
}

static int connect_to_page_server(void)
{
	if (!opts.use_page_server)
		return 0;

	if (opts.ps_socket != -1) {
		page_server_sk = opts.ps_socket;
		pr_info("Reusing ps socket %d\n", page_server_sk);
	} else {
		page_server_sk = setup_tcp_client(opts.addr);
		if (page_server_sk == -1)
			return -1;
	}

	if (tls_x509_init(page_server_sk, false)) {
		close_safe(&page_server_sk);
		return -1;
	}
	/*
	 * CORK the socket at the very beginning. As per ANK
	 * the corked by default socket with sporadic NODELAY-s
	 * on urgent data is the smartest mode ever.
	 */
	tcp_cork(page_server_sk, true);
	return 0;
}

int connect_to_page_server_to_send(void)
{
	if (connect_to_page_server())
		return -1;

	if (opts.use_page_server && opts.page_server_streams > 1) {
		if (ps_tx_init(opts.page_server_streams)) {
			tls_terminate_session(true);
			close_safe(&page_server_sk);
			return -1;
		}
	}

	return 0;
}

int disconnect_from_page_server(void)
{
	struct page_server_iov pi = {};
	int32_t status = -1;
	int ret = -1;
	int tx_err = 0;

	if (!opts.use_page_server)
		return 0;

	if (page_server_sk == -1)
		return 0;

	pr_info("Disconnect from the page server\n");

	if (ps_tx.active) {
		if (ps_tx_sync())
			tx_err = -1;
		if (ps_tx_shutdown(tx_err != 0))
			tx_err = -1;
	}

	if (opts.ps_socket != -1)
		/*
		 * The socket might not get closed (held by
		 * the parent process) so we must order the
		 * page-server to terminate itself.
		 */
		pi.cmd = PS_IOV_FORCE_CLOSE;
	else
		pi.cmd = PS_IOV_CLOSE;

	if (send_psi(page_server_sk, &pi))
		goto out;
	tcp_nodelay(page_server_sk, true);

	if (recv_full(page_server_sk, &status, sizeof(status), "page-server final status")) {
		goto out;
	}

	ret = tx_err;
out:
	tls_terminate_session(ret != 0);
	close_safe(&page_server_sk);

	return ret ?: status;
}

struct ps_async_read {
	unsigned long rb; /* read bytes */
	unsigned long goal;
	unsigned long nr_pages;

	struct page_server_iov pi;
	void *pages;

	ps_async_read_complete complete;
	void *priv;

	struct list_head l;
};

static LIST_HEAD(async_reads);

static inline void async_read_set_goal(struct ps_async_read *ar, unsigned long nr_pages)
{
	ar->goal = sizeof(ar->pi) + nr_pages * PAGE_SIZE;
	ar->nr_pages = nr_pages;
}

static void init_ps_async_read(struct ps_async_read *ar, void *buf, unsigned long nr_pages, ps_async_read_complete complete,
			       void *priv)
{
	ar->pages = buf;
	ar->rb = 0;
	ar->complete = complete;
	ar->priv = priv;
	async_read_set_goal(ar, nr_pages);
}

static int page_server_start_async_read(void *buf, unsigned long nr_pages, ps_async_read_complete complete, void *priv)
{
	struct ps_async_read *ar;

	ar = xmalloc(sizeof(*ar));
	if (ar == NULL)
		return -1;

	init_ps_async_read(ar, buf, nr_pages, complete, priv);
	list_add_tail(&ar->l, &async_reads);
	return 0;
}

/*
 * There are two possible event types we need to handle:
 * - page info is available as a reply to request_remote_page
 * - page data is available, and it follows page info we've just received
 * Since the on dump side communications are completely synchronous,
 * we can return to epoll right after the reception of page info and
 * for sure the next time socket event will occur we'll get page data
 * related to info we've just received
 */
static int page_server_read(struct ps_async_read *ar, int flags)
{
	int ret, need;
	void *buf;

	if (ar->rb < sizeof(ar->pi)) {
		/* Header */
		buf = ((void *)&ar->pi) + ar->rb;
		need = sizeof(ar->pi) - ar->rb;
	} else {
		/* page-serer may return less pages than we asked for */
		if (ar->pi.nr_pages < ar->nr_pages)
			async_read_set_goal(ar, ar->pi.nr_pages);
		/* Page(s) data itself */
		buf = ar->pages + (ar->rb - sizeof(ar->pi));
		need = ar->goal - ar->rb;
	}

	ret = __recv(page_server_sk, buf, need, flags);
	if (ret < 0) {
		if (flags == MSG_DONTWAIT && (errno == EAGAIN || errno == EINTR)) {
			ret = 0;
		} else {
			pr_perror("Error reading data from page server");
			return -1;
		}
	}

	ar->rb += ret;
	if (ar->rb < ar->goal)
		return 1;

	/*
	 * IO complete -- notify the caller and drop the request
	 */
	BUG_ON(ar->rb > ar->goal);
	return ar->complete((int)ar->pi.dst_id, (unsigned long)ar->pi.vaddr, (int)ar->pi.nr_pages, ar->priv);
}

static int page_server_async_read(struct epoll_rfd *f)
{
	struct ps_async_read *ar;
	int ret;

	BUG_ON(list_empty(&async_reads));
	ar = list_first_entry(&async_reads, struct ps_async_read, l);
	ret = page_server_read(ar, MSG_DONTWAIT);

	if (ret > 0)
		return 0;
	if (!ret) {
		list_del(&ar->l);
		xfree(ar);
	}

	return ret;
}

static int page_server_hangup_event(struct epoll_rfd *rfd)
{
	pr_err("Remote side closed connection\n");
	return -1;
}

static struct epoll_rfd ps_rfd;

int connect_to_page_server_to_recv(int epfd)
{
	if (connect_to_page_server())
		return -1;

	ps_rfd.fd = page_server_sk;
	ps_rfd.read_event = page_server_async_read;
	ps_rfd.hangup_event = page_server_hangup_event;

	return epoll_add_rfd(epfd, &ps_rfd);
}

int request_remote_pages(unsigned long img_id, unsigned long addr, unsigned long nr_pages)
{
	struct page_server_iov pi = {
		.cmd = PS_IOV_GET,
		.nr_pages = nr_pages,
		.vaddr = addr,
		.dst_id = img_id,
	};

	/* Do not block the event loop while issuing an asynchronous request. */
	if (send_psi_flags(page_server_sk, &pi, MSG_DONTWAIT))
		return -1;

	tcp_nodelay(page_server_sk, true);
	return 0;
}

static int page_server_start_sync_read(void *buf, unsigned long nr, ps_async_read_complete complete, void *priv)
{
	struct ps_async_read ar;
	int ret = 1;

	init_ps_async_read(&ar, buf, nr, complete, priv);
	while (ret == 1)
		ret = page_server_read(&ar, MSG_WAITALL);
	return ret;
}

int page_server_start_read(void *buf, unsigned long nr, ps_async_read_complete complete, void *priv, unsigned flags)
{
	if (flags & PR_ASYNC)
		return page_server_start_async_read(buf, nr, complete, priv);
	else
		return page_server_start_sync_read(buf, nr, complete, priv);
}
