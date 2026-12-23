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
#include <ngx_stream.h>

#include "ngx_cert_expiry.h"


/*
 * freenginx still calls the configuration of a stream server's TLS by the
 * name nginx gave up for this one; the members read here are the same.
 */
#if (defined freenginx)
typedef ngx_stream_ssl_conf_t  ngx_stream_ssl_srv_conf_t;
#endif


/*
 * The stream part: the certificates of stream servers and
 * $ssl_expiry_days for a session.  They are read, checked and reported by
 * the core module like those of http servers, by the same worker on the
 * same timer, and appear in cert_expiry_status with context="stream".
 */


static ngx_int_t ngx_stream_cert_expiry_add_variables(ngx_conf_t *cf);
static ngx_int_t ngx_stream_cert_expiry_variable(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_stream_cert_expiry_postconf(ngx_conf_t *cf);


/*
 * The two settings are the core module's, and allowed here as well so that
 * a configuration without an http block can set them.
 */
static ngx_command_t  ngx_stream_cert_expiry_commands[] = {

    { ngx_string("cert_expiry_warn"),
      NGX_STREAM_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_cert_expiry_set_time,
      0,
      offsetof(ngx_cert_expiry_conf_t, warn),
      NULL },

    { ngx_string("cert_expiry_check"),
      NGX_STREAM_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_cert_expiry_set_time,
      0,
      offsetof(ngx_cert_expiry_conf_t, interval),
      NULL },

      ngx_null_command
};


static ngx_stream_module_t  ngx_stream_cert_expiry_module_ctx = {
    ngx_stream_cert_expiry_add_variables,   /* preconfiguration */
    ngx_stream_cert_expiry_postconf,        /* postconfiguration */

    NULL,                                   /* create main configuration */
    NULL,                                   /* init main configuration */

    NULL,                                   /* create server configuration */
    NULL                                    /* merge server configuration */
};


ngx_module_t  ngx_stream_cert_expiry_module = {
    NGX_MODULE_V1,
    &ngx_stream_cert_expiry_module_ctx,     /* module context */
    ngx_stream_cert_expiry_commands,        /* module directives */
    NGX_STREAM_MODULE,                      /* module type */
    NULL,                                   /* init master */
    NULL,                                   /* init module */
    NULL,                                   /* init process */
    NULL,                                   /* init thread */
    NULL,                                   /* exit thread */
    NULL,                                   /* exit process */
    NULL,                                   /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_str_t  ngx_stream_cert_expiry_name =
    ngx_string("ssl_expiry_days");


static ngx_int_t
ngx_stream_cert_expiry_variable(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, uintptr_t data)
{
    return ngx_cert_expiry_variable(s->connection, s->connection->pool, v);
}


static ngx_int_t
ngx_stream_cert_expiry_add_variables(ngx_conf_t *cf)
{
    ngx_stream_variable_t  *var;

    var = ngx_stream_add_variable(cf, &ngx_stream_cert_expiry_name,
                                  NGX_STREAM_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }

    var->get_handler = ngx_stream_cert_expiry_variable;

    return NGX_OK;
}


/* every file named by an ssl_certificate of a stream server */
static ngx_int_t
ngx_stream_cert_expiry_postconf(ngx_conf_t *cf)
{
    ngx_uint_t                     i;
    ngx_stream_ssl_srv_conf_t     *sscf;
    ngx_stream_core_srv_conf_t   **cscfp;
    ngx_stream_core_main_conf_t   *cmcf;

    cmcf = ngx_stream_conf_get_module_main_conf(cf, ngx_stream_core_module);

    cscfp = cmcf->servers.elts;

    for (i = 0; i < cmcf->servers.nelts; i++) {

        sscf = cscfp[i]->ctx->srv_conf[ngx_stream_ssl_module.ctx_index];

        if (sscf == NULL) {
            continue;
        }

        if (ngx_cert_expiry_add_server(cf, NGX_CERT_EXPIRY_STREAM,
                                       sscf->certificates,
                                       sscf->certificate_values != NULL,
                                       &sscf->ssl, cscfp[i]->file_name,
                                       cscfp[i]->line)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}
