#ifndef _NGX_REQ_PROF_H_INCLUDED_
#define _NGX_REQ_PROF_H_INCLUDED_

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

void ngx_req_prof_ev_enter(void);
void ngx_req_prof_ev_exit(void);

void ngx_req_prof_recv_begin(int is_https);
void ngx_req_prof_recv_end(ssize_t n);

void ngx_req_prof_req_created(void *c_ptr, void *r_ptr, int is_https, uint64_t conn_req_num);
void ngx_req_prof_req_free_begin(void *r_ptr, void *pool_ptr,
                                 const void *cbuf_start, size_t cbuf_len,
                                 uint64_t sent_bytes);
void ngx_req_prof_req_free_end(void);

void ngx_req_prof_palloc_large(void *pool_ptr, void *alloc_ptr, size_t size);

void ngx_req_prof_conn_init(void *c_ptr, int is_https);
void ngx_req_prof_hs_enter(void *c_ptr);
void ngx_req_prof_hs_exit(void *c_ptr, int completed);

#endif /* _NGX_REQ_PROF_H_INCLUDED_ */
