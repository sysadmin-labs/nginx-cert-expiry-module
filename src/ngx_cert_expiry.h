/*
 * Copyright (c) 2026, Jochen Neumeister <joneum@FreeBSD.org>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY DAMAGES WHATSOEVER ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE.
 */

/*
 * What the http and the stream part share.  The list of files, the timer
 * and the zone live in a core module of their own, so that a stream block
 * is watched without an http block, and an http block without
 * cert_expiry_status still logs.  The core module sits in the same object
 * as the http part: a loadable build keeps the one file name it always had.
 */

#ifndef _NGX_CERT_EXPIRY_H_INCLUDED_
#define _NGX_CERT_EXPIRY_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>


/* the blocks a certificate can be named in, and the label they get */
#define NGX_CERT_EXPIRY_HTTP       0
#define NGX_CERT_EXPIRY_STREAM     1
#define NGX_CERT_EXPIRY_CONTEXTS   2

#define NGX_CERT_EXPIRY_SHA256     32


/*
 * What the last look at a file found.  It holds no pointer, because it is
 * what the checking worker copies into shared memory for the others.
 */
typedef struct {
    int64_t       not_after;    /* of the certificate in the file */
    time_t        checked;      /* when the file was last looked at */
    time_t        read;         /* when it was last read, 0 for never */
    ngx_uint_t    readable;     /* the last look could read it */
    u_char        sha256[NGX_CERT_EXPIRY_SHA256];
} ngx_cert_expiry_disk_t;


/* the certificate one block took from a file into its SSL_CTX */
typedef struct {
    ngx_uint_t    named;        /* a server of this block names the file */
    ngx_uint_t    loaded;       /* and nginx's copy of it was found */
    int64_t       not_after;
    u_char        sha256[NGX_CERT_EXPIRY_SHA256];
} ngx_cert_expiry_side_t;


typedef struct {
    ngx_str_t     name;         /* the file, as the configuration names it */
    time_t        expires;      /* when it runs out, read in the master */
    ngx_uint_t    valid;        /* the file could be read */

    ngx_cert_expiry_disk_t  disk;

    ngx_cert_expiry_side_t  side[NGX_CERT_EXPIRY_CONTEXTS];
} ngx_cert_expiry_cert_t;


/* a certificate that names no file this module could look at */
typedef struct {
    ngx_uint_t    context;
    ngx_str_t     reason;
    ngx_str_t     certificate;  /* the directive's text, or its prefix */
    ngx_str_t     file;         /* the server block that names it */
    ngx_uint_t    line;
} ngx_cert_expiry_skip_t;


typedef struct {
    ngx_array_t   certs;        /* of ngx_cert_expiry_cert_t */
    ngx_array_t   skipped;      /* of ngx_cert_expiry_skip_t */

    ngx_msec_t    interval;     /* how often the check runs again */
    time_t        warn;         /* warn below this many seconds left */

    /* the blocks that set it, a bit for each */
    ngx_uint_t    interval_from;
    ngx_uint_t    warn_from;

    ngx_shm_zone_t          *shm_zone;
    ngx_slab_pool_t         *shpool;
    ngx_cert_expiry_disk_t  *shared;    /* one per entry of certs */
} ngx_cert_expiry_conf_t;


#define ngx_cert_expiry_get_conf(cycle)                                       \
    ((ngx_cert_expiry_conf_t *) ngx_get_conf((cycle)->conf_ctx,               \
                                             ngx_cert_expiry_module))


char *ngx_cert_expiry_set_time(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
ngx_int_t ngx_cert_expiry_add_server(ngx_conf_t *cf, ngx_uint_t context,
    ngx_array_t *certificates, ngx_uint_t variables, ngx_ssl_t *ssl,
    u_char *file, ngx_uint_t line);
ngx_int_t ngx_cert_expiry_add_zone(ngx_conf_t *cf);
ngx_int_t ngx_cert_expiry_variable(ngx_connection_t *c, ngx_pool_t *pool,
    ngx_variable_value_t *v);


extern ngx_module_t  ngx_cert_expiry_module;
extern ngx_str_t     ngx_cert_expiry_contexts[];


#endif /* _NGX_CERT_EXPIRY_H_INCLUDED_ */
