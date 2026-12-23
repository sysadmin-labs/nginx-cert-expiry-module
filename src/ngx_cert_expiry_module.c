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
#include <ngx_event.h>
#include <ngx_http.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "ngx_cert_expiry.h"


/*
 * Two fences against a notAfter that overflows a 32 bit time_t, which is
 * what FreeBSD on i386 still has.
 *
 * The first one is on the days: days times 86400 has to stay inside time_t
 * by itself, and 24000 * 86400 is 2073600000, a little under the 2147483647
 * that fits.  The second one is on the sum, because the remaining time is
 * added to the clock and the clock already eats most of that range: in 2026
 * only about eleven years of it are left.  A date past either fence is
 * reported as being on it, which for a certificate decades out is no loss.
 */
#define NGX_CERT_EXPIRY_MAX_DAYS  24000

#define NGX_CERT_EXPIRY_MAX_TIME                                              \
    ((time_t) ((((uint64_t) 1) << (sizeof(time_t) * 8 - 1)) - 1))

/* a timer of zero fires on every turn of the event loop */
#define NGX_CERT_EXPIRY_MIN_CHECK 1000


static void *ngx_cert_expiry_create_conf(ngx_cycle_t *cycle);
static char *ngx_cert_expiry_init_conf(ngx_cycle_t *cycle, void *conf);
static void ngx_cert_expiry_stream_missing(ngx_cycle_t *cycle);
static ngx_int_t ngx_cert_expiry_init_module(ngx_cycle_t *cycle);
static ngx_int_t ngx_cert_expiry_init_process(ngx_cycle_t *cycle);
static void ngx_cert_expiry_exit_process(ngx_cycle_t *cycle);
static void ngx_cert_expiry_timer(ngx_event_t *ev);
static void ngx_cert_expiry_check(ngx_cert_expiry_conf_t *cecf,
    ngx_log_t *log, ngx_uint_t reread);
static time_t ngx_cert_expiry_days(int days, int seconds);
static ngx_int_t ngx_cert_expiry_read(ngx_str_t *file, time_t *expires,
    ngx_cert_expiry_disk_t *disk, ngx_log_t *log, ngx_uint_t quiet);
static ngx_int_t ngx_cert_expiry_identify(X509 *cert, int64_t *not_after,
    u_char *sha256);
static void ngx_cert_expiry_publish(ngx_cert_expiry_conf_t *cecf);
static void ngx_cert_expiry_loaded(ngx_cert_expiry_cert_t *cert,
    ngx_cert_expiry_side_t *side, ngx_ssl_t *ssl);
static ngx_uint_t ngx_cert_expiry_named(ngx_cert_expiry_cert_t *cert,
    ngx_cert_expiry_side_t *side, X509 *x509);
static ngx_int_t ngx_cert_expiry_skip(ngx_cert_expiry_conf_t *cecf,
    ngx_uint_t context, char *reason, ngx_str_t *certificate, u_char *file,
    ngx_uint_t line);
static ngx_int_t ngx_cert_expiry_init_zone(ngx_shm_zone_t *shm_zone,
    void *data);


static ngx_core_module_t  ngx_cert_expiry_module_ctx = {
    ngx_string("cert_expiry"),
    ngx_cert_expiry_create_conf,
    ngx_cert_expiry_init_conf
};


ngx_module_t  ngx_cert_expiry_module = {
    NGX_MODULE_V1,
    &ngx_cert_expiry_module_ctx,            /* module context */
    NULL,                                   /* module directives */
    NGX_CORE_MODULE,                        /* module type */
    NULL,                                   /* init master */
    ngx_cert_expiry_init_module,            /* init module */
    ngx_cert_expiry_init_process,           /* init process */
    NULL,                                   /* init thread */
    NULL,                                   /* exit thread */
    ngx_cert_expiry_exit_process,           /* exit process */
    NULL,                                   /* exit master */
    NGX_MODULE_V1_PADDING
};


ngx_str_t  ngx_cert_expiry_contexts[] = {
    ngx_string("http"),
    ngx_string("stream")
};


static ngx_event_t  ngx_cert_expiry_event;

/*
 * ngx_add_timer() and ngx_del_timer() read ev->data as an ngx_connection_t
 * to name a descriptor in their debug lines, so a timer without a
 * connection of its own needs one that can be read.  This is the same dummy
 * nginx uses for its cache manager.
 */
static ngx_connection_t  ngx_cert_expiry_dumb;


static ngx_str_t  ngx_cert_expiry_zone =
    ngx_string("cert_expiry");


/*
 * Made for every cycle, whether or not a block names a certificate: the
 * http and the stream part add to it while their blocks are read, and
 * either may come first or be missing.
 */
static void *
ngx_cert_expiry_create_conf(ngx_cycle_t *cycle)
{
    ngx_cert_expiry_conf_t  *cecf;

    cecf = ngx_pcalloc(cycle->pool, sizeof(ngx_cert_expiry_conf_t));
    if (cecf == NULL) {
        return NULL;
    }

    if (ngx_array_init(&cecf->certs, cycle->pool, 4,
                       sizeof(ngx_cert_expiry_cert_t))
        != NGX_OK)
    {
        return NULL;
    }

    if (ngx_array_init(&cecf->skipped, cycle->pool, 1,
                       sizeof(ngx_cert_expiry_skip_t))
        != NGX_OK)
    {
        return NULL;
    }

    cecf->warn = NGX_CONF_UNSET;
    cecf->interval = NGX_CONF_UNSET_MSEC;

    return cecf;
}


static char *
ngx_cert_expiry_init_conf(ngx_cycle_t *cycle, void *conf)
{
    ngx_cert_expiry_conf_t  *cecf = conf;

    /* 14d */
    ngx_conf_init_value(cecf->warn, 14 * 86400);

    /* 12h */
    ngx_conf_init_msec_value(cecf->interval, 12 * 60 * 60 * 1000);

    /*
     * The zone was asked for by the http block, which may have been read
     * before the stream block added its files, so it is sized only now,
     * with the whole configuration read and before the cycle maps it.
     */
    if (cecf->shm_zone) {
        cecf->shm_zone->shm.size =
            8 * ngx_pagesize
            + ngx_align(cecf->certs.nelts * sizeof(ngx_cert_expiry_disk_t),
                        ngx_pagesize);
    }

    ngx_cert_expiry_stream_missing(cycle);

    return NGX_CONF_OK;
}


/*
 * A loadable build ships the stream part as an object of its own.  Loaded
 * without it, the stream servers would go unwatched and the inventory would
 * look complete, so that is said once per configuration.
 */
static void
ngx_cert_expiry_stream_missing(ngx_cycle_t *cycle)
{
    char          *name;
    ngx_uint_t     i, ssl, ours;
    ngx_module_t  *stream;

    stream = NULL;
    ssl = 0;
    ours = 0;

    for (i = 0; cycle->modules[i]; i++) {

        name = cycle->modules[i]->name;

        if (name == NULL) {
            continue;
        }

        if (ngx_strcmp(name, "ngx_stream_module") == 0) {
            stream = cycle->modules[i];

        } else if (ngx_strcmp(name, "ngx_stream_ssl_module") == 0) {
            ssl = 1;

        } else if (ngx_strcmp(name, "ngx_stream_cert_expiry_module") == 0) {
            ours = 1;
        }
    }

    if (stream == NULL || !ssl || ours
        || cycle->conf_ctx[stream->index] == NULL)
    {
        return;
    }

    ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                  "cert_expiry: ngx_stream_cert_expiry_module is not loaded, "
                  "the certificates of the stream block are not watched");
}


/*
 * cert_expiry_warn and cert_expiry_check, in the http and in the stream
 * block.  There is one timer and one threshold for every certificate, so a
 * value given in both blocks has to be the same.
 */
char *
ngx_cert_expiry_set_time(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    time_t                   sec;
    ngx_int_t                value;
    ngx_str_t               *args;
    ngx_uint_t               context, *from, warn;
    ngx_msec_t               msec;
    ngx_cert_expiry_conf_t  *cecf;

    cecf = ngx_cert_expiry_get_conf(cf->cycle);

    context = (cf->module_type == NGX_HTTP_MODULE) ? NGX_CERT_EXPIRY_HTTP
                                                   : NGX_CERT_EXPIRY_STREAM;

    warn = (cmd->offset == offsetof(ngx_cert_expiry_conf_t, warn));

    from = warn ? &cecf->warn_from : &cecf->interval_from;

    if (*from & (1 << context)) {
        return "is duplicate";
    }

    args = cf->args->elts;

    value = ngx_parse_time(&args[1], warn);
    if (value == NGX_ERROR) {
        return "invalid value";
    }

    if (warn) {
        sec = (time_t) value;

        if (*from && sec != cecf->warn) {
            goto differs;
        }

        cecf->warn = sec;

    } else {
        msec = (ngx_msec_t) value;

        if (msec < NGX_CERT_EXPIRY_MIN_CHECK) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "\"cert_expiry_check\" must be at least 1s");
            return NGX_CONF_ERROR;
        }

        if (*from && msec != cecf->interval) {
            goto differs;
        }

        cecf->interval = msec;
    }

    *from |= 1 << context;

    return NGX_CONF_OK;

differs:

    /* two blocks only, so the one that set it first is the other one */
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "\"%V\" differs from the one in the %V block, "
                       "one value covers every certificate",
                       &cmd->name, &ngx_cert_expiry_contexts[context ^ 1]);

    return NGX_CONF_ERROR;
}


/*
 * Days left on the certificate this connection was served with: the one
 * OpenSSL picked, not the first one configured.  The two differ on a server
 * carrying an RSA and an ECDSA certificate.  The same for an http request
 * and a stream session, both hand in their connection.
 */
ngx_int_t
ngx_cert_expiry_variable(ngx_connection_t *c, ngx_pool_t *pool,
    ngx_variable_value_t *v)
{
    u_char     *p;
    time_t      left;
    X509       *cert;
    int         days, seconds;
    ASN1_TIME  *notafter;

    if (c->ssl == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    cert = SSL_get_certificate(c->ssl->connection);
    if (cert == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    notafter = X509_getm_notAfter(cert);
    if (notafter == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    if (!ASN1_TIME_diff(&days, &seconds, NULL, notafter)) {
        ERR_clear_error();
        v->not_found = 1;
        return NGX_OK;
    }

    left = ngx_cert_expiry_days(days, seconds);

    p = ngx_pnalloc(pool, NGX_INT_T_LEN + 1);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_sprintf(p, "%T", left) - p;
    v->data = p;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;

    return NGX_OK;
}


/*
 * Days left, rounded towards the past.  ASN1_TIME_diff() hands back days
 * and seconds separately; dropping the seconds would report 0 for a
 * certificate that ran out an hour ago, which is the one number nobody may
 * confuse with "still valid".  A notAfter far enough out to overflow a 32
 * bit time_t is pinned at a hundred years.
 */
static time_t
ngx_cert_expiry_days(int days, int seconds)
{
    time_t  left;

    if (days > NGX_CERT_EXPIRY_MAX_DAYS) {
        days = NGX_CERT_EXPIRY_MAX_DAYS;

    } else if (days < -NGX_CERT_EXPIRY_MAX_DAYS) {
        days = -NGX_CERT_EXPIRY_MAX_DAYS;
    }

    left = (time_t) days * 86400 + seconds;

    if (left < 0 && left % 86400 != 0) {
        return left / 86400 - 1;
    }

    return left / 86400;
}


/*
 * When the certificate in this file runs out.  The master reads it first,
 * where the privileges are still those of the process that started nginx: a
 * worker runs as an unprivileged user and a certificate on disk is commonly
 * readable by root alone.  A worker reads it again on every check and keeps
 * quiet when it may not, which is what "quiet" is for.
 */
static ngx_int_t
ngx_cert_expiry_read(ngx_str_t *file, time_t *expires,
    ngx_cert_expiry_disk_t *disk, ngx_log_t *log, ngx_uint_t quiet)
{
    BIO        *bio;
    X509       *cert;
    int         days, seconds;
    time_t      left;
    ngx_uint_t  level;
    ASN1_TIME  *notafter;

    /* a worker that may not read the file is not an error, see the caller */
    level = quiet ? NGX_LOG_INFO : NGX_LOG_ERR;

    bio = BIO_new_file((char *) file->data, "r");
    if (bio == NULL) {
        ERR_clear_error();
        ngx_log_error(level, log, 0,
                      "cert_expiry: cannot open \"%V\"", file);
        return NGX_ERROR;
    }

    cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);

    BIO_free(bio);

    if (cert == NULL) {
        ERR_clear_error();
        ngx_log_error(level, log, 0,
                      "cert_expiry: \"%V\" holds no PEM certificate", file);
        return NGX_ERROR;
    }

    notafter = X509_getm_notAfter(cert);

    if (notafter == NULL
        || !ASN1_TIME_diff(&days, &seconds, NULL, notafter)
        || ngx_cert_expiry_identify(cert, &disk->not_after, disk->sha256)
           != NGX_OK)
    {
        ERR_clear_error();
        ngx_log_error(level, log, 0,
                      "cert_expiry: \"%V\" has no readable notAfter", file);
        X509_free(cert);
        return NGX_ERROR;
    }

    X509_free(cert);

    /* both ends, or the fence is the overflow it was put there to stop */
    if (days > NGX_CERT_EXPIRY_MAX_DAYS) {
        days = NGX_CERT_EXPIRY_MAX_DAYS;
        seconds = 0;

    } else if (days < -NGX_CERT_EXPIRY_MAX_DAYS) {
        days = -NGX_CERT_EXPIRY_MAX_DAYS;
        seconds = 0;
    }

    left = (time_t) days * 86400 + seconds;

    /* and the sum, which the clock has already used most of the room for */
    if (left > NGX_CERT_EXPIRY_MAX_TIME - ngx_time()) {
        *expires = NGX_CERT_EXPIRY_MAX_TIME;

    } else {
        *expires = ngx_time() + left;
    }

    return NGX_OK;
}


/*
 * The notAfter as a Unix time, to the second, and a digest of the whole
 * certificate.
 *
 * The time is the distance from the epoch and not from the clock: two
 * reads of the same certificate a second apart have to give the same
 * number, or the loaded certificate and the one on disk could never be
 * shown as equal.  The digest is what tells a renewal from the certificate
 * it replaces, since a reissue need not move the notAfter at all.
 */
static ngx_int_t
ngx_cert_expiry_identify(X509 *cert, int64_t *not_after, u_char *sha256)
{
    int           days, seconds, rc;
    unsigned int  len;
    ASN1_TIME    *epoch;

    epoch = ASN1_TIME_set(NULL, 0);
    if (epoch == NULL) {
        return NGX_ERROR;
    }

    rc = ASN1_TIME_diff(&days, &seconds, epoch, X509_get0_notAfter(cert));

    ASN1_TIME_free(epoch);

    if (!rc) {
        return NGX_ERROR;
    }

    *not_after = (int64_t) days * 86400 + seconds;

    len = NGX_CERT_EXPIRY_SHA256;

    if (!X509_digest(cert, EVP_sha256(), sha256, &len)
        || len != NGX_CERT_EXPIRY_SHA256)
    {
        return NGX_ERROR;
    }

    return NGX_OK;
}


static void
ngx_cert_expiry_check(ngx_cert_expiry_conf_t *cecf, ngx_log_t *log,
    ngx_uint_t reread)
{
    time_t                   left, ago, expires;
    ngx_uint_t               i;
    ngx_cert_expiry_disk_t   disk;
    ngx_cert_expiry_cert_t  *cert;

    cert = cecf->certs.elts;

    for (i = 0; i < cecf->certs.nelts; i++) {

        /*
         * The date the master read is the one that is certain to exist; a
         * worker may not be allowed to read the file at all.  But a renewal
         * replaces the file without telling anybody, and a date frozen at
         * startup would then count down past zero and keep reporting a
         * certificate that has long been replaced.  So the file is read
         * again where that is possible, and the date from the master stands
         * where it is not.
         */
        if (reread) {
            cert[i].disk.checked = ngx_time();

            if (ngx_cert_expiry_read(&cert[i].name, &expires, &disk, log, 1)
                == NGX_OK)
            {
                cert[i].expires = expires;
                cert[i].valid = 1;

                cert[i].disk.not_after = disk.not_after;
                cert[i].disk.read = cert[i].disk.checked;
                cert[i].disk.readable = 1;
                ngx_memcpy(cert[i].disk.sha256, disk.sha256,
                           NGX_CERT_EXPIRY_SHA256);

            } else {
                cert[i].disk.readable = 0;
            }
        }

        if (!cert[i].valid) {
            continue;
        }

        left = cert[i].expires - ngx_time();

        if (left <= 0) {

            /* under a day counts as one, never as none */
            ago = -left / 86400;

            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "certificate \"%V\" expired %T days ago",
                          &cert[i].name, ago ? ago : 1);
            continue;
        }

        if (left <= cecf->warn) {
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "certificate \"%V\" expires in %T days",
                          &cert[i].name, (time_t) (left / 86400));
            continue;
        }

        ngx_log_error(NGX_LOG_INFO, log, 0,
                      "certificate \"%V\" is good for %T more days",
                      &cert[i].name, (time_t) (left / 86400));
    }

    if (reread) {
        ngx_cert_expiry_publish(cecf);
    }
}


/*
 * Hand what this process found to every other worker.  One worker checks,
 * so without this a scrape answered by any other one would show the dates
 * of the moment the configuration was read: a renewal seen by the checking
 * worker would be visible or not depending on which worker took the
 * connection.
 */
static void
ngx_cert_expiry_publish(ngx_cert_expiry_conf_t *cecf)
{
    ngx_uint_t               i;
    ngx_cert_expiry_cert_t  *cert;

    if (cecf->shared == NULL) {
        return;
    }

    cert = cecf->certs.elts;

    ngx_shmtx_lock(&cecf->shpool->mutex);

    for (i = 0; i < cecf->certs.nelts; i++) {
        cecf->shared[i] = cert[i].disk;
    }

    ngx_shmtx_unlock(&cecf->shpool->mutex);
}


static void
ngx_cert_expiry_timer(ngx_event_t *ev)
{
    ngx_cert_expiry_conf_t  *cecf;

    /*
     * From the cycle and not from a pointer kept across the reload: the
     * configuration this timer was armed for may be gone by now.
     */
    cecf = ngx_cert_expiry_get_conf(ngx_cycle);
    if (cecf == NULL) {
        return;
    }

    ngx_cert_expiry_check(cecf, ev->log, 1);

    if (!ngx_exiting && !ngx_terminate && !ngx_quit) {
        ngx_add_timer(ev, cecf->interval);
    }
}


/*
 * The dates a worker starts from, read where the privileges still allow it.
 * A worker that may read the files picks up a renewal on its own; one that
 * may not keeps counting down from these.
 */
static ngx_int_t
ngx_cert_expiry_init_module(ngx_cycle_t *cycle)
{
    ngx_uint_t               i;
    ngx_cert_expiry_cert_t  *cert;
    ngx_cert_expiry_conf_t  *cecf;

    cecf = ngx_cert_expiry_get_conf(cycle);

    if (cecf == NULL || cecf->certs.nelts == 0) {
        return NGX_OK;
    }

    /*
     * "nginx -t" reads the configuration as whoever runs it, and a
     * certificate readable by root alone would make every such test print an
     * error about a file the test has no business opening.
     */
    if (ngx_test_config) {
        return NGX_OK;
    }

    cert = cecf->certs.elts;

    for (i = 0; i < cecf->certs.nelts; i++) {
        cert[i].valid = (ngx_cert_expiry_read(&cert[i].name, &cert[i].expires,
                                              &cert[i].disk, cycle->log, 0)
                         == NGX_OK);

        cert[i].disk.checked = ngx_time();
        cert[i].disk.readable = cert[i].valid;
        cert[i].disk.read = cert[i].valid ? cert[i].disk.checked : 0;
    }

    /* the zone already exists here, the cycle maps it before this runs */
    ngx_cert_expiry_publish(cecf);

    return NGX_OK;
}


static ngx_int_t
ngx_cert_expiry_init_process(ngx_cycle_t *cycle)
{
    ngx_cert_expiry_conf_t  *cecf;

    cecf = ngx_cert_expiry_get_conf(cycle);

    if (cecf == NULL || cecf->certs.nelts == 0) {
        return NGX_OK;
    }

    /*
     * One worker reports: every worker writing the same line would say the
     * same thing once per worker.  It is also the one that checks, and
     * the others answer cert_expiry_status from what it publishes.
     */
    if (ngx_process == NGX_PROCESS_WORKER && ngx_worker != 0) {
        return NGX_OK;
    }

    ngx_cert_expiry_check(cecf, cycle->log, 0);

    ngx_cert_expiry_dumb.fd = (ngx_socket_t) -1;

    ngx_cert_expiry_event.handler = ngx_cert_expiry_timer;
    ngx_cert_expiry_event.log = cycle->log;
    ngx_cert_expiry_event.data = &ngx_cert_expiry_dumb;
    ngx_cert_expiry_event.cancelable = 1;

    ngx_add_timer(&ngx_cert_expiry_event, cecf->interval);

    return NGX_OK;
}


static void
ngx_cert_expiry_exit_process(ngx_cycle_t *cycle)
{
    if (ngx_cert_expiry_event.timer_set) {
        ngx_del_timer(&ngx_cert_expiry_event);
    }
}


/*
 * Collect the files one server names, once each across every server and
 * both blocks.  Called while the block is read, after nginx has loaded the
 * certificates into the server's SSL_CTX, so a worker never walks the
 * configuration for this.
 *
 * "variables" is set when the server's ssl_certificate or
 * ssl_certificate_key carries variables.  The file name is then known only
 * once a handshake has named a server, and the literal text of the
 * directive names no file, so there is nothing to read here.  A variable in
 * the key alone does the same: nginx then loads every certificate of the
 * server per handshake.
 */
ngx_int_t
ngx_cert_expiry_add_server(ngx_conf_t *cf, ngx_uint_t context,
    ngx_array_t *certificates, ngx_uint_t variables, ngx_ssl_t *ssl,
    u_char *file, ngx_uint_t line)
{
    ngx_str_t               *values, full, data;
    ngx_uint_t               j, k;
    ngx_cert_expiry_cert_t  *cert;
    ngx_cert_expiry_conf_t  *cecf;

    if (certificates == NULL) {
        return NGX_OK;
    }

    cecf = ngx_cert_expiry_get_conf(cf->cycle);

    values = certificates->elts;

    if (variables) {
        ngx_conf_log_error(NGX_LOG_INFO, cf, 0,
                           "cert_expiry: a certificate given with "
                           "variables is not watched");

        for (j = 0; j < certificates->nelts; j++) {
            if (ngx_cert_expiry_skip(cecf, context, "variables", &values[j],
                                     file, line)
                != NGX_OK)
            {
                return NGX_ERROR;
            }
        }

        return NGX_OK;
    }

    for (j = 0; j < certificates->nelts; j++) {

        /*
         * nginx takes a certificate inline as well, "data:...".  That
         * names no file, so there is nothing here to open and a date
         * to read.  Only the prefix goes into the inventory: the rest
         * is the certificate itself.
         *
         * "engine:" and "store:" are forms of a key only.  A
         * certificate named so is a file of that name below the
         * prefix, and by the time this runs nginx has loaded it and
         * made its name a full path, so it is watched like any other.
         */
        if (ngx_strncmp(values[j].data, "data:", 5) == 0) {
            ngx_conf_log_error(NGX_LOG_INFO, cf, 0,
                               "cert_expiry: a certificate that is not "
                               "a file is not watched");

            ngx_str_set(&data, "data:");

            if (ngx_cert_expiry_skip(cecf, context, "data", &data, file,
                                     line)
                != NGX_OK)
            {
                return NGX_ERROR;
            }

            continue;
        }

        full = values[j];

        if (ngx_conf_full_name(cf->cycle, &full, 1) != NGX_OK) {
            return NGX_ERROR;
        }

        cert = cecf->certs.elts;

        for (k = 0; k < cecf->certs.nelts; k++) {
            if (cert[k].name.len == full.len
                && ngx_strncmp(cert[k].name.data, full.data, full.len) == 0)
            {
                break;
            }
        }

        if (k < cecf->certs.nelts) {
            cert = &cert[k];

        } else {
            cert = ngx_array_push(&cecf->certs);
            if (cert == NULL) {
                return NGX_ERROR;
            }

            ngx_memzero(cert, sizeof(ngx_cert_expiry_cert_t));
            cert->name = full;
        }

        cert->side[context].named = 1;

        if (!cert->side[context].loaded) {
            ngx_cert_expiry_loaded(cert, &cert->side[context], ssl);
        }
    }

    return NGX_OK;
}


/*
 * The certificate nginx loaded from this file, found by the name nginx
 * itself hangs on every certificate it puts into a context.  That is what
 * the server presents, read at the same moment nginx read it, and it holds
 * for a server with an RSA and an ECDSA certificate as much as for one
 * with a single file.  An http and a stream server naming the same file
 * have an SSL_CTX each, and each block's side is taken from its own.
 *
 * nginx keeps the certificates of a context in an array.  freenginx has
 * no such array: it hangs the last certificate on the SSL_CTX and every
 * certificate before it on the one loaded after it, as nginx did before
 * it had the array.  The name on the certificate is the same in both.
 */
static void
ngx_cert_expiry_loaded(ngx_cert_expiry_cert_t *cert,
    ngx_cert_expiry_side_t *side, ngx_ssl_t *ssl)
{
#if (defined freenginx)

    X509  *x509;

    /*
     * A stream server that names a certificate and has no "listen ... ssl"
     * gets no SSL_CTX in freenginx: nothing was loaded for it.
     */
    if (ssl->ctx == NULL) {
        return;
    }

    for (x509 = SSL_CTX_get_ex_data(ssl->ctx, ngx_ssl_certificate_index);
         x509 != NULL;
         x509 = X509_get_ex_data(x509, ngx_ssl_next_certificate_index))
    {
        if (ngx_cert_expiry_named(cert, side, x509)) {
            return;
        }
    }

#else

    X509       **x509;
    ngx_uint_t   i;

    x509 = ssl->certs.elts;

    for (i = 0; i < ssl->certs.nelts; i++) {

        if (ngx_cert_expiry_named(cert, side, x509[i])) {
            return;
        }
    }

#endif
}


/* whether nginx loaded this certificate from the file, and if so, its side */
static ngx_uint_t
ngx_cert_expiry_named(ngx_cert_expiry_cert_t *cert,
    ngx_cert_expiry_side_t *side, X509 *x509)
{
    char  *name;

    name = X509_get_ex_data(x509, ngx_ssl_certificate_name_index);

    if (name == NULL
        || ngx_strlen(name) != cert->name.len
        || ngx_strncmp(name, cert->name.data, cert->name.len) != 0)
    {
        return 0;
    }

    if (ngx_cert_expiry_identify(x509, &side->not_after, side->sha256)
        == NGX_OK)
    {
        side->loaded = 1;

    } else {
        ERR_clear_error();
    }

    return 1;
}


/*
 * A certificate the inventory cannot cover is listed as such, with the
 * server block that names it, so that an empty inventory is never taken
 * for a complete one.
 */
static ngx_int_t
ngx_cert_expiry_skip(ngx_cert_expiry_conf_t *cecf, ngx_uint_t context,
    char *reason, ngx_str_t *certificate, u_char *file, ngx_uint_t line)
{
    ngx_str_t                why, where;
    ngx_uint_t               i;
    ngx_cert_expiry_skip_t  *skip;

    why.data = (u_char *) reason;
    why.len = ngx_strlen(reason);

    where.data = file;
    where.len = file ? ngx_strlen(file) : 0;

    skip = cecf->skipped.elts;

    for (i = 0; i < cecf->skipped.nelts; i++) {
        if (skip[i].context == context
            && skip[i].line == line
            && skip[i].file.data == where.data
            && skip[i].reason.len == why.len
            && ngx_strncmp(skip[i].reason.data, why.data, why.len) == 0
            && skip[i].certificate.len == certificate->len
            && ngx_strncmp(skip[i].certificate.data, certificate->data,
                           certificate->len)
               == 0)
        {
            return NGX_OK;
        }
    }

    skip = ngx_array_push(&cecf->skipped);
    if (skip == NULL) {
        return NGX_ERROR;
    }

    skip->context = context;
    skip->reason = why;
    skip->certificate = *certificate;
    skip->file = where;
    skip->line = line;

    return NGX_OK;
}


/*
 * One worker checks, and every worker may be asked: the result has to be
 * where all of them can read it.  Asked for by cert_expiry_status, sized
 * in ngx_cert_expiry_init_conf() once every block has been read.
 *
 * Never reused across a reload.  A worker of the old generation keeps
 * running its timer until it has served its last connection, and it would
 * go on writing its own list into a zone the new generation had laid out
 * for another one.
 */
ngx_int_t
ngx_cert_expiry_add_zone(ngx_conf_t *cf)
{
    ngx_shm_zone_t          *shm_zone;
    ngx_cert_expiry_conf_t  *cecf;

    cecf = ngx_cert_expiry_get_conf(cf->cycle);

    if (cecf->shm_zone) {
        return NGX_OK;
    }

    shm_zone = ngx_shared_memory_add(cf, &ngx_cert_expiry_zone, 0,
                                     &ngx_cert_expiry_module);
    if (shm_zone == NULL) {
        return NGX_ERROR;
    }

    shm_zone->init = ngx_cert_expiry_init_zone;
    shm_zone->data = cecf;
    shm_zone->noreuse = 1;

    cecf->shm_zone = shm_zone;

    return NGX_OK;
}


static ngx_int_t
ngx_cert_expiry_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    ngx_slab_pool_t         *shpool;
    ngx_cert_expiry_conf_t  *cecf;

    /* data is the previous generation's; the zone is never reused */

    cecf = shm_zone->data;
    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;

    cecf->shpool = shpool;

    if (cecf->certs.nelts == 0) {
        return NGX_OK;
    }

    cecf->shared = ngx_slab_calloc(shpool, cecf->certs.nelts
                                           * sizeof(ngx_cert_expiry_disk_t));
    if (cecf->shared == NULL) {
        return NGX_ERROR;
    }

    return NGX_OK;
}
