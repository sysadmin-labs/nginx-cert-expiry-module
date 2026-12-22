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

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_http_ssl_module.h>

#include "ngx_cert_expiry.h"


/*
 * The http part: the certificates of http servers, $ssl_expiry_days for a
 * request and cert_expiry_status.  The list of files, the reading, the
 * timer and the zone are the core module's, see ngx_cert_expiry_module.c.
 */
typedef struct {
    ngx_cert_expiry_conf_t  *core;      /* of the cycle this belongs to */
    ngx_uint_t               status;    /* a location serves the inventory */
} ngx_http_cert_expiry_main_conf_t;


static ngx_int_t ngx_http_cert_expiry_add_variables(ngx_conf_t *cf);
static ngx_int_t ngx_http_cert_expiry_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static void *ngx_http_cert_expiry_create_main_conf(ngx_conf_t *cf);
static ngx_int_t ngx_http_cert_expiry_postconf(ngx_conf_t *cf);
static char *ngx_http_cert_expiry_status(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_http_cert_expiry_status_handler(ngx_http_request_t *r);
static size_t ngx_http_cert_expiry_escaped(ngx_str_t *value);
static u_char *ngx_http_cert_expiry_escape(u_char *p, ngx_str_t *value);


static ngx_command_t  ngx_http_cert_expiry_commands[] = {

    { ngx_string("cert_expiry_warn"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_cert_expiry_set_time,
      0,
      offsetof(ngx_cert_expiry_conf_t, warn),
      NULL },

    { ngx_string("cert_expiry_check"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_cert_expiry_set_time,
      0,
      offsetof(ngx_cert_expiry_conf_t, interval),
      NULL },

    { ngx_string("cert_expiry_status"),
      NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS,
      ngx_http_cert_expiry_status,
      0,
      0,
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_cert_expiry_module_ctx = {
    ngx_http_cert_expiry_add_variables,     /* preconfiguration */
    ngx_http_cert_expiry_postconf,          /* postconfiguration */

    ngx_http_cert_expiry_create_main_conf,  /* create main configuration */
    NULL,                                   /* init main configuration */

    NULL,                                   /* create server configuration */
    NULL,                                   /* merge server configuration */

    NULL,                                   /* create location configuration */
    NULL                                    /* merge location configuration */
};


ngx_module_t  ngx_http_cert_expiry_module = {
    NGX_MODULE_V1,
    &ngx_http_cert_expiry_module_ctx,       /* module context */
    ngx_http_cert_expiry_commands,          /* module directives */
    NGX_HTTP_MODULE,                        /* module type */
    NULL,                                   /* init master */
    NULL,                                   /* init module */
    NULL,                                   /* init process */
    NULL,                                   /* init thread */
    NULL,                                   /* exit thread */
    NULL,                                   /* exit process */
    NULL,                                   /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_str_t  ngx_http_cert_expiry_name =
    ngx_string("ssl_expiry_days");


static ngx_int_t
ngx_http_cert_expiry_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    return ngx_cert_expiry_variable(r->connection, r->pool, v);
}


static ngx_int_t
ngx_http_cert_expiry_add_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t  *var;

    var = ngx_http_add_variable(cf, &ngx_http_cert_expiry_name,
                                NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }

    var->get_handler = ngx_http_cert_expiry_variable;

    return NGX_OK;
}


static void *
ngx_http_cert_expiry_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_cert_expiry_main_conf_t  *cemcf;

    cemcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_cert_expiry_main_conf_t));
    if (cemcf == NULL) {
        return NULL;
    }

    /*
     * A request reaches the core module through its own configuration, so
     * that a scrape is answered from the cycle it belongs to.
     */
    cemcf->core = ngx_cert_expiry_get_conf(cf->cycle);

    return cemcf;
}


/* every file named by an ssl_certificate of an http server */
static ngx_int_t
ngx_http_cert_expiry_postconf(ngx_conf_t *cf)
{
    ngx_uint_t                         i;
    ngx_http_ssl_srv_conf_t           *sscf;
    ngx_http_core_srv_conf_t         **cscfp;
    ngx_http_core_main_conf_t         *cmcf;
    ngx_http_cert_expiry_main_conf_t  *cemcf;

    cemcf = ngx_http_conf_get_module_main_conf(cf,
                                               ngx_http_cert_expiry_module);
    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    cscfp = cmcf->servers.elts;

    for (i = 0; i < cmcf->servers.nelts; i++) {

        sscf = cscfp[i]->ctx->srv_conf[ngx_http_ssl_module.ctx_index];

        if (sscf == NULL) {
            continue;
        }

        if (ngx_cert_expiry_add_server(cf, NGX_CERT_EXPIRY_HTTP,
                                       sscf->certificates,
                                       sscf->certificate_values != NULL,
                                       &sscf->ssl, cscfp[i]->file_name,
                                       cscfp[i]->line)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    if (cemcf->status) {
        return ngx_cert_expiry_add_zone(cf);
    }

    return NGX_OK;
}


static char *
ngx_http_cert_expiry_status(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_core_loc_conf_t          *clcf;
    ngx_http_cert_expiry_main_conf_t  *cemcf;

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = ngx_http_cert_expiry_status_handler;

    cemcf = ngx_http_conf_get_module_main_conf(cf,
                                               ngx_http_cert_expiry_module);
    cemcf->status = 1;

    return NGX_CONF_OK;
}


/*
 * The metric families, in the order they are written.  The first six
 * carry one sample per watched file and block that names it.
 */
#define NGX_HTTP_CERT_EXPIRY_LOADED     0
#define NGX_HTTP_CERT_EXPIRY_FILE       1
#define NGX_HTTP_CERT_EXPIRY_READABLE   2
#define NGX_HTTP_CERT_EXPIRY_PENDING    3
#define NGX_HTTP_CERT_EXPIRY_CHECKED    4
#define NGX_HTTP_CERT_EXPIRY_READ       5
#define NGX_HTTP_CERT_EXPIRY_PER_FILE   6
#define NGX_HTTP_CERT_EXPIRY_INTERVAL   6
#define NGX_HTTP_CERT_EXPIRY_SKIPPED    7
#define NGX_HTTP_CERT_EXPIRY_FAMILIES   8


typedef struct {
    ngx_str_t     name;
    ngx_str_t     help;
} ngx_http_cert_expiry_family_t;


static ngx_http_cert_expiry_family_t  ngx_http_cert_expiry_families[] = {

    { ngx_string("nginx_cert_expiry_loaded_not_after_timestamp_seconds"),
      ngx_string("notAfter of the certificate nginx loaded from the file, "
                 "as a Unix time.") },

    { ngx_string("nginx_cert_expiry_file_not_after_timestamp_seconds"),
      ngx_string("notAfter of the certificate in the file when it was last "
                 "read, as a Unix time.") },

    { ngx_string("nginx_cert_expiry_file_readable"),
      ngx_string("1 if the last check could read the file, 0 if it could "
                 "not.") },

    { ngx_string("nginx_cert_expiry_reload_pending"),
      ngx_string("1 if the file held another certificate than the loaded "
                 "one when it was last read.") },

    { ngx_string("nginx_cert_expiry_last_check_timestamp_seconds"),
      ngx_string("When the file was last looked at, as a Unix time.") },

    { ngx_string("nginx_cert_expiry_last_success_timestamp_seconds"),
      ngx_string("When the file was last read, as a Unix time.") },

    { ngx_string("nginx_cert_expiry_check_interval_seconds"),
      ngx_string("Time between two checks, from cert_expiry_check.") },

    { ngx_string("nginx_cert_expiry_not_inventoried"),
      ngx_string("A certificate that names no file this module can watch, "
                 "with the server block that names it.") }
};


#define NGX_HTTP_CERT_EXPIRY_NAME_MAX   64


/*
 * The inventory in the Prometheus text format.  Nothing here reads a
 * file: the dates come from the last check, out of shared memory.
 *
 * Every sample of a file carries the block that names it, http or stream,
 * because a file named in both is loaded twice, into an SSL_CTX of each.
 * The disk side is the same read for both and is written for both, so
 * that every family of a file has the same labels and two of them can be
 * matched one to one.
 */
static ngx_int_t
ngx_http_cert_expiry_status_handler(ngx_http_request_t *r)
{
    u_char                            *p;
    size_t                             len;
    int64_t                            value;
    ngx_int_t                          rc;
    ngx_buf_t                         *b;
    ngx_str_t                         *name, *context;
    ngx_uint_t                         i, c, f, n, present;
    ngx_chain_t                        out;
    ngx_table_elt_t                   *h;
    ngx_cert_expiry_disk_t            *disk;
    ngx_cert_expiry_cert_t            *cert;
    ngx_cert_expiry_side_t            *side;
    ngx_cert_expiry_skip_t            *skip;
    ngx_cert_expiry_conf_t            *cecf;
    ngx_http_cert_expiry_main_conf_t  *cemcf;

    if (!(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        h = ngx_list_push(&r->headers_out.headers);
        if (h == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        h->hash = 1;
        h->next = NULL;
        ngx_str_set(&h->key, "Allow");
        ngx_str_set(&h->value, "GET, HEAD");

        return NGX_HTTP_NOT_ALLOWED;
    }

    rc = ngx_http_discard_request_body(r);

    if (rc != NGX_OK) {
        return rc;
    }

    cemcf = ngx_http_get_module_main_conf(r, ngx_http_cert_expiry_module);
    cecf = cemcf->core;

    n = cecf->certs.nelts;
    cert = cecf->certs.elts;
    disk = NULL;

    if (n) {
        disk = ngx_palloc(r->pool, n * sizeof(ngx_cert_expiry_disk_t));
        if (disk == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        /* a copy, so that the lock is held for that and not the writing */

        if (cecf->shared) {
            ngx_shmtx_lock(&cecf->shpool->mutex);
            ngx_memcpy(disk, cecf->shared,
                       n * sizeof(ngx_cert_expiry_disk_t));
            ngx_shmtx_unlock(&cecf->shpool->mutex);

        } else {
            for (i = 0; i < n; i++) {
                disk[i] = cert[i].disk;
            }
        }
    }

    len = 0;

    for (f = 0; f < NGX_HTTP_CERT_EXPIRY_FAMILIES; f++) {
        len += sizeof("# HELP  \n# TYPE  gauge\n") - 1
               + 2 * ngx_http_cert_expiry_families[f].name.len
               + ngx_http_cert_expiry_families[f].help.len;
    }

    len += NGX_HTTP_CERT_EXPIRY_NAME_MAX + sizeof(" .000\n") - 1
           + NGX_INT_T_LEN;

    for (i = 0; i < n; i++) {
        for (c = 0; c < NGX_CERT_EXPIRY_CONTEXTS; c++) {

            if (!cert[i].side[c].named) {
                continue;
            }

            len += NGX_HTTP_CERT_EXPIRY_PER_FILE
                   * (NGX_HTTP_CERT_EXPIRY_NAME_MAX
                      + sizeof("{context=\"\",file=\"\"} \n") - 1
                      + ngx_cert_expiry_contexts[c].len
                      + ngx_http_cert_expiry_escaped(&cert[i].name)
                      + NGX_INT64_LEN);
        }
    }

    skip = cecf->skipped.elts;

    for (i = 0; i < cecf->skipped.nelts; i++) {
        len += NGX_HTTP_CERT_EXPIRY_NAME_MAX
               + sizeof("{context=\"\",reason=\"\",certificate=\"\","
                        "config_file=\"\",config_line=\"\"} 1\n") - 1
               + ngx_cert_expiry_contexts[skip[i].context].len
               + ngx_http_cert_expiry_escaped(&skip[i].reason)
               + ngx_http_cert_expiry_escaped(&skip[i].certificate)
               + ngx_http_cert_expiry_escaped(&skip[i].file)
               + NGX_INT_T_LEN;
    }

    b = ngx_create_temp_buf(r->pool, len);
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    p = b->last;

    for (f = 0; f < NGX_HTTP_CERT_EXPIRY_FAMILIES; f++) {

        name = &ngx_http_cert_expiry_families[f].name;

        p = ngx_sprintf(p, "# HELP %V %V\n# TYPE %V gauge\n",
                        name, &ngx_http_cert_expiry_families[f].help, name);

        if (f == NGX_HTTP_CERT_EXPIRY_INTERVAL) {
            p = ngx_sprintf(p, "%V %M.%03M\n", name,
                            cecf->interval / 1000, cecf->interval % 1000);
            continue;
        }

        if (f == NGX_HTTP_CERT_EXPIRY_SKIPPED) {
            for (i = 0; i < cecf->skipped.nelts; i++) {
                p = ngx_sprintf(p, "%V{context=\"%V\",reason=\"", name,
                                &ngx_cert_expiry_contexts[skip[i].context]);
                p = ngx_http_cert_expiry_escape(p, &skip[i].reason);
                p = ngx_cpymem(p, "\",certificate=\"",
                               sizeof("\",certificate=\"") - 1);
                p = ngx_http_cert_expiry_escape(p, &skip[i].certificate);
                p = ngx_cpymem(p, "\",config_file=\"",
                               sizeof("\",config_file=\"") - 1);
                p = ngx_http_cert_expiry_escape(p, &skip[i].file);
                p = ngx_sprintf(p, "\",config_line=\"%ui\"} 1\n",
                                skip[i].line);
            }

            continue;
        }

        for (i = 0; i < n; i++) {
            for (c = 0; c < NGX_CERT_EXPIRY_CONTEXTS; c++) {

                side = &cert[i].side[c];

                if (!side->named) {
                    continue;
                }

                present = 1;
                value = 0;

                switch (f) {

                case NGX_HTTP_CERT_EXPIRY_LOADED:
                    present = side->loaded;
                    value = side->not_after;
                    break;

                case NGX_HTTP_CERT_EXPIRY_FILE:
                    present = (disk[i].read != 0);
                    value = disk[i].not_after;
                    break;

                case NGX_HTTP_CERT_EXPIRY_READABLE:
                    value = disk[i].readable ? 1 : 0;
                    break;

                case NGX_HTTP_CERT_EXPIRY_PENDING:
                    /* the whole certificate, a reissue may keep the date */
                    present = side->loaded && disk[i].read != 0;
                    value = ngx_memcmp(side->sha256, disk[i].sha256,
                                       NGX_CERT_EXPIRY_SHA256) != 0;
                    break;

                case NGX_HTTP_CERT_EXPIRY_CHECKED:
                    present = (disk[i].checked != 0);
                    value = disk[i].checked;
                    break;

                default: /* NGX_HTTP_CERT_EXPIRY_READ */
                    present = (disk[i].read != 0);
                    value = disk[i].read;
                    break;
                }

                if (!present) {
                    continue;
                }

                context = &ngx_cert_expiry_contexts[c];

                p = ngx_sprintf(p, "%V{context=\"%V\",file=\"", name,
                                context);
                p = ngx_http_cert_expiry_escape(p, &cert[i].name);
                p = ngx_sprintf(p, "\"} %L\n", value);
            }
        }
    }

    b->last = p;
    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = b->last - b->pos;

    ngx_str_set(&r->headers_out.content_type, "text/plain; version=0.0.4");
    r->headers_out.content_type_len = r->headers_out.content_type.len;
    r->headers_out.content_type_lowcase = NULL;

    rc = ngx_http_send_header(r);

    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}


/*
 * A label value takes a backslash, a double quote and a line feed only as
 * escapes, and has to be UTF-8.  A path is a string of bytes, so a byte
 * that is not part of a UTF-8 sequence becomes U+FFFD: the label then
 * differs from the name on disk in that byte, but the answer stays one a
 * scraper can parse, and every other label in it stays readable.
 */
static size_t
ngx_http_cert_expiry_escaped(ngx_str_t *value)
{
    u_char  *p, *last, *start;
    size_t   len;

    len = 0;
    p = value->data;
    last = p + value->len;

    while (p < last) {

        if (*p == '\\' || *p == '"' || *p == '\n') {
            len += 2;
            p++;
            continue;
        }

        if (*p < 0x80) {
            len++;
            p++;
            continue;
        }

        start = p;

        if (ngx_utf8_decode(&p, last - p) > 0x10ffff) {
            len += 3;
            p = start + 1;
            continue;
        }

        len += p - start;
    }

    return len;
}


static u_char *
ngx_http_cert_expiry_escape(u_char *dst, ngx_str_t *value)
{
    u_char  *p, *last, *start;

    p = value->data;
    last = p + value->len;

    while (p < last) {

        switch (*p) {

        case '\\':
            *dst++ = '\\';
            *dst++ = '\\';
            p++;
            continue;

        case '"':
            *dst++ = '\\';
            *dst++ = '"';
            p++;
            continue;

        case '\n':
            *dst++ = '\\';
            *dst++ = 'n';
            p++;
            continue;
        }

        if (*p < 0x80) {
            *dst++ = *p++;
            continue;
        }

        start = p;

        if (ngx_utf8_decode(&p, last - p) > 0x10ffff) {
            *dst++ = 0xef;
            *dst++ = 0xbf;
            *dst++ = 0xbd;
            p = start + 1;
            continue;
        }

        dst = ngx_cpymem(dst, start, p - start);
    }

    return dst;
}
