/*
 * Atropos Multi-Threaded Nginx Worker Isolation Support (ngx_mt_seg.h)
 *
 * Replaces fork()-based multi-process workers in ngx_master_process_cycle()
 * with in-process pthreads + per-worker isolated memory arenas + hardware
 * Segment-Based Isolation (AtroposV1/V2).
 *
 * Runtime modes (ERIM_MT_MODE env or /tmp/erim_mt_mode):
 *   0: Standard fork() multi-process workers (baseline)
 *   1: pthread multi-thread workers with private arenas (no HW isolation)
 *   2: pthread multi-thread workers + Atropos HW Segment-Based Isolation
 */

#ifndef _NGX_MT_SEG_H_INCLUDED_
#define _NGX_MT_SEG_H_INCLUDED_

#include <stddef.h>
#include <stdint.h>

#define NGX_MT_MAX_WORKERS     8
#define NGX_MT_ARENA_SIZE      (8U * 1024U * 1024U)   /* 8 MiB per worker */
#define NGX_MT_MASTER_ARENA_SZ (4U * 1024U * 1024U)   /* 4 MiB master shared init */
#define NGX_MT_STACK_SIZE      (256U * 1024U)         /* 256 KiB per worker stack */
#define NGX_MT_VAULT_SIZE      (64U * 1024U)          /* 64 KiB master private vault */

#define NGX_MT_MODE_FORK       0
#define NGX_MT_MODE_PTHREAD    1
#define NGX_MT_MODE_SEG_ISO    2

/* Global mode & configuration */
extern int      ngx_mt_mode;
extern int      ngx_mt_sectest;
extern int      ngx_mt_num_workers;

/* Initialize master shared arena, OpenSSL memory hooks, and read mode.
 * Must be called at the very start of main() before ngx_init_cycle(). */
void ngx_mt_init_master(void);

/* Record Nginx shared memory (e.g., nginx_shared_zone from ngx_shm_alloc). */
void ngx_mt_register_shm(void *addr, size_t size);

/* Per-worker isolated arena allocator hooks (called from ngx_alloc.c & OpenSSL). */
void *ngx_mt_arena_alloc(size_t size);
void *ngx_mt_arena_memalign(size_t alignment, size_t size);
void *ngx_mt_arena_realloc(void *ptr, size_t size);
void  ngx_mt_arena_free(void *ptr);
int   ngx_mt_in_worker_arena(void);

/* Spawn/wait/stop hooks for ngx_master_process_cycle() */
void ngx_mt_begin_spawn_timer(int n_workers);
void ngx_mt_fork_worker_ready(void);
void ngx_mt_wait_fork_workers_ready(int n_workers);

/* Spawn N worker threads in ngx_start_worker_processes() (modes 1 & 2).
 * worker_fn receives cloned per-worker cycle and worker index. */
struct ngx_cycle_s;
typedef void (*ngx_mt_worker_loop_pt)(struct ngx_cycle_s *wcycle, int worker_id);
int  ngx_mt_start_worker_threads(struct ngx_cycle_s *master_cycle,
                                 int n_workers,
                                 ngx_mt_worker_loop_pt loop_fn);

/* Called by master on terminate/quit to join worker threads & write stats. */
void ngx_mt_stop_worker_threads(void);

/* Increment per-worker request counter (for verifying load distribution). */
void ngx_mt_note_request(void);

/* Dump stats (also called on clean shutdown). */
void ngx_mt_dump_stats(void);

#endif /* _NGX_MT_SEG_H_INCLUDED_ */
