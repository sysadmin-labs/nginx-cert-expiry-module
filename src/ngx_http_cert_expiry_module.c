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

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>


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
#define NGX_HTTP_CERT_EXPIRY_MAX_DAYS  24000

#define NGX_HTTP_CERT_EXPIRY_MAX_TIME                                         \
    ((time_t) ((((uint64_t) 1) << (sizeof(time_t) * 8 - 1)) - 1))

/* a timer of zero fires on every turn of the event loop */
#define NGX_HTTP_CERT_EXPIRY_MIN_CHECK 1000

#define NGX_HTTP_CERT_EXPIRY_SHA256    32


/*
 * What the last look at a file found.  It holds no pointer, because it is
 * what the checking worker copies into shared memory for the others.
 */
typedef struct {
    int64_t       not_after;    /* of the certificate in the file */
    time_t        checked;      /* when the file was last looked at */
    time_t        read;         /* when it was last read, 0 for never */
    ngx_uint_t    readable;     /* the last look could read it */
    u_char        sha256[NGX_HTTP_CERT_EXPIRY_SHA256];
} ngx_http_cert_expiry_disk_t;


typedef struct {
    ngx_str_t     name;         /* the file, as the configuration names it */
    time_t        expires;      /* when it runs out, read in the master */
    ngx_uint_t    valid;        /* the file could be read */

    ngx_http_cert_expiry_disk_t  disk;

    /* the certificate nginx took from this file into its SSL_CTX */
    int64_t       loaded_not_after;
    ngx_uint_t    loaded;
    u_char        loaded_sha256[NGX_HTTP_CERT_EXPIRY_SHA256];
} ngx_http_cert_expiry_cert_t;


/* a certificate that names no file this module could look at */
typedef struct {
    ngx_str_t     reason;
    ngx_str_t     certificate;  /* the directive's text, or its prefix */
    ngx_str_t     file;         /* the server block that names it */
    ngx_uint_t    line;
} ngx_http_cert_expiry_skip_t;


typedef struct {
    ngx_array_t  *certs;        /* of ngx_http_cert_expiry_cert_t */
    ngx_array_t  *skipped;      /* of ngx_http_cert_expiry_skip_t */
    ngx_msec_t    interval;     /* how often the check runs again */
    time_t        warn;         /* warn below this many seconds left */

    ngx_uint_t    status;       /* a location serves the inventory */

    ngx_slab_pool_t              *shpool;
    ngx_http_cert_expiry_disk_t  *shared;   /* one per entry of certs */
} ngx_http_cert_expiry_main_conf_t;


static ngx_int_t ngx_http_cert_expiry_add_variables(ngx_conf_t *cf);
static ngx_int_t ngx_http_cert_expiry_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static void *ngx_http_cert_expiry_create_main_conf(ngx_conf_t *cf);
static char *ngx_http_cert_expiry_init_main_conf(ngx_conf_t *cf, void *conf);
static ngx_int_t ngx_http_cert_expiry_postconf(ngx_conf_t *cf);
static ngx_int_t ngx_http_cert_expiry_init_module(ngx_cycle_t *cycle);
static ngx_int_t ngx_http_cert_expiry_init_process(ngx_cycle_t *cycle);
static void ngx_http_cert_expiry_exit_process(ngx_cycle_t *cycle);
static void ngx_http_cert_expiry_timer(ngx_event_t *ev);
static void ngx_http_cert_expiry_check(
    ngx_http_cert_expiry_main_conf_t *cemcf, ngx_log_t *log,
    ngx_uint_t reread);
static time_t ngx_http_cert_expiry_days(int days, int seconds);
static ngx_int_t ngx_http_cert_expiry_read(ngx_str_t *file, time_t *expires,
    ngx_http_cert_expiry_disk_t *disk, ngx_log_t *log, ngx_uint_t quiet);
static ngx_int_t ngx_http_cert_expiry_identify(X509 *cert,
    int64_t *not_after, u_char *sha256);
static void ngx_http_cert_expiry_publish(
    ngx_http_cert_expiry_main_conf_t *cemcf);
static void ngx_http_cert_expiry_loaded(ngx_http_cert_expiry_cert_t *cert,
    ngx_ssl_t *ssl);
static ngx_int_t ngx_http_cert_expiry_skip(
    ngx_http_cert_expiry_main_conf_t *cemcf, char *reason,
    ngx_str_t *certificate, ngx_http_core_srv_conf_t *cscf);
static ngx_int_t ngx_http_cert_expiry_init_zone(ngx_shm_zone_t *shm_zone,
    void *data);
static char *ngx_http_cert_expiry_status(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_http_cert_expiry_status_handler(ngx_http_request_t *r);
static size_t ngx_http_cert_expiry_escaped(ngx_str_t *value);
static u_char *ngx_http_cert_expiry_escape(u_char *p, ngx_str_t *value);


static ngx_command_t  ngx_http_cert_expiry_commands[] = {

    { ngx_string("cert_expiry_warn"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_sec_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(ngx_http_cert_expiry_main_conf_t, warn),
      NULL },

    { ngx_string("cert_expiry_check"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(ngx_http_cert_expiry_main_conf_t, interval),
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
    ngx_http_cert_expiry_init_main_conf,    /* init main configuration */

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
    ngx_http_cert_expiry_init_module,       /* init module */
    ngx_http_cert_expiry_init_process,      /* init process */
    NULL,                                   /* init thread */
    NULL,                                   /* exit thread */
    ngx_http_cert_expiry_exit_process,      /* exit process */
    NULL,                                   /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_event_t  ngx_http_cert_expiry_event;

/*
 * ngx_add_timer() and ngx_del_timer() read ev->data as an ngx_connection_t
 * to name a descriptor in their debug lines, so a timer without a
 * connection of its own needs one that can be read.  This is the same dummy
 * nginx uses for its cache manager.
 */
static ngx_connection_t  ngx_http_cert_expiry_dumb;


static ngx_str_t  ngx_http_cert_expiry_name =
    ngx_string("ssl_expiry_days");

static ngx_str_t  ngx_http_cert_expiry_zone =
    ngx_string("cert_expiry");


/*
 * Days left on the certificate this connection was served with: the one
 * OpenSSL picked, not the first one configured.  The two differ on a server
 * carrying an RSA and an ECDSA certificate.
 */
static ngx_int_t
ngx_http_cert_expiry_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char     *p;
    time_t      left;
    X509       *cert;
    int         days, seconds;
    ASN1_TIME  *notafter;

    if (r->connection->ssl == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    cert = SSL_get_certificate(r->connection->ssl->connection);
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

    left = ngx_http_cert_expiry_days(days, seconds);

    p = ngx_pnalloc(r->pool, NGX_INT_T_LEN + 1);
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


/*
 * Days left, rounded towards the past.  ASN1_TIME_diff() hands back days
 * and seconds separately; dropping the seconds would report 0 for a
 * certificate that ran out an hour ago, which is the one number nobody may
 * confuse with "still valid".  A notAfter far enough out to overflow a 32
 * bit time_t is pinned at a hundred years.
 */
static time_t
ngx_http_cert_expiry_days(int days, int seconds)
{
    time_t  left;

    if (days > NGX_HTTP_CERT_EXPIRY_MAX_DAYS) {
        days = NGX_HTTP_CERT_EXPIRY_MAX_DAYS;

    } else if (days < -NGX_HTTP_CERT_EXPIRY_MAX_DAYS) {
        days = -NGX_HTTP_CERT_EXPIRY_MAX_DAYS;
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
ngx_http_cert_expiry_read(ngx_str_t *file, time_t *expires,
    ngx_http_cert_expiry_disk_t *disk, ngx_log_t *log, ngx_uint_t quiet)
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
        || ngx_http_cert_expiry_identify(cert, &disk->not_after, disk->sha256)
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
    if (days > NGX_HTTP_CERT_EXPIRY_MAX_DAYS) {
        days = NGX_HTTP_CERT_EXPIRY_MAX_DAYS;
        seconds = 0;

    } else if (days < -NGX_HTTP_CERT_EXPIRY_MAX_DAYS) {
        days = -NGX_HTTP_CERT_EXPIRY_MAX_DAYS;
        seconds = 0;
    }

    left = (time_t) days * 86400 + seconds;

    /* and the sum, which the clock has already used most of the room for */
    if (left > NGX_HTTP_CERT_EXPIRY_MAX_TIME - ngx_time()) {
        *expires = NGX_HTTP_CERT_EXPIRY_MAX_TIME;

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
ngx_http_cert_expiry_identify(X509 *cert, int64_t *not_after, u_char *sha256)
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

    len = NGX_HTTP_CERT_EXPIRY_SHA256;

    if (!X509_digest(cert, EVP_sha256(), sha256, &len)
        || len != NGX_HTTP_CERT_EXPIRY_SHA256)
    {
        return NGX_ERROR;
    }

    return NGX_OK;
}


static void
ngx_http_cert_expiry_check(ngx_http_cert_expiry_main_conf_t *cemcf,
    ngx_log_t *log, ngx_uint_t reread)
{
    time_t                        left, ago, expires;
    ngx_uint_t                    i;
    ngx_http_cert_expiry_disk_t   disk;
    ngx_http_cert_expiry_cert_t  *cert;

    if (cemcf->certs == NULL) {
        return;
    }

    cert = cemcf->certs->elts;

    for (i = 0; i < cemcf->certs->nelts; i++) {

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

            if (ngx_http_cert_expiry_read(&cert[i].name, &expires, &disk,
                                          log, 1)
                == NGX_OK)
            {
                cert[i].expires = expires;
                cert[i].valid = 1;

                cert[i].disk.not_after = disk.not_after;
                cert[i].disk.read = cert[i].disk.checked;
                cert[i].disk.readable = 1;
                ngx_memcpy(cert[i].disk.sha256, disk.sha256,
                           NGX_HTTP_CERT_EXPIRY_SHA256);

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

        if (left <= cemcf->warn) {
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
        ngx_http_cert_expiry_publish(cemcf);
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
ngx_http_cert_expiry_publish(ngx_http_cert_expiry_main_conf_t *cemcf)
{
    ngx_uint_t                    i;
    ngx_http_cert_expiry_cert_t  *cert;

    if (cemcf->shared == NULL) {
        return;
    }

    cert = cemcf->certs->elts;

    ngx_shmtx_lock(&cemcf->shpool->mutex);

    for (i = 0; i < cemcf->certs->nelts; i++) {
        cemcf->shared[i] = cert[i].disk;
    }

    ngx_shmtx_unlock(&cemcf->shpool->mutex);
}


static void
ngx_http_cert_expiry_timer(ngx_event_t *ev)
{
    ngx_http_cert_expiry_main_conf_t  *cemcf;

    /*
     * From the cycle and not from a pointer kept across the reload: the
     * configuration this timer was armed for may be gone by now.
     */
    cemcf = ngx_http_cycle_get_module_main_conf(ngx_cycle,
                                                ngx_http_cert_expiry_module);
    if (cemcf == NULL) {
        return;
    }

    ngx_http_cert_expiry_check(cemcf, ev->log, 1);

    if (!ngx_exiting && !ngx_terminate && !ngx_quit) {
        ngx_add_timer(ev, cemcf->interval);
    }
}


/*
 * The dates a worker starts from, read where the privileges still allow it.
 * A worker that may read the files picks up a renewal on its own; one that
 * may not keeps counting down from these.
 */
static ngx_int_t
ngx_http_cert_expiry_init_module(ngx_cycle_t *cycle)
{
    ngx_uint_t                         i;
    ngx_http_cert_expiry_cert_t       *cert;
    ngx_http_cert_expiry_main_conf_t  *cemcf;

    cemcf = ngx_http_cycle_get_module_main_conf(cycle,
                                                ngx_http_cert_expiry_module);

    if (cemcf == NULL || cemcf->certs == NULL) {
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

    cert = cemcf->certs->elts;

    for (i = 0; i < cemcf->certs->nelts; i++) {
        cert[i].valid = (ngx_http_cert_expiry_read(&cert[i].name,
                                                   &cert[i].expires,
                                                   &cert[i].disk,
                                                   cycle->log, 0) == NGX_OK);

        cert[i].disk.checked = ngx_time();
        cert[i].disk.readable = cert[i].valid;
        cert[i].disk.read = cert[i].valid ? cert[i].disk.checked : 0;
    }

    /* the zone already exists here, the cycle maps it before this runs */
    ngx_http_cert_expiry_publish(cemcf);

    return NGX_OK;
}


static ngx_int_t
ngx_http_cert_expiry_init_process(ngx_cycle_t *cycle)
{
    ngx_http_cert_expiry_main_conf_t  *cemcf;

    cemcf = ngx_http_cycle_get_module_main_conf(cycle,
                                                ngx_http_cert_expiry_module);

    if (cemcf == NULL || cemcf->certs == NULL || cemcf->certs->nelts == 0) {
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

    ngx_http_cert_expiry_check(cemcf, cycle->log, 0);

    ngx_http_cert_expiry_dumb.fd = (ngx_socket_t) -1;

    ngx_http_cert_expiry_event.handler = ngx_http_cert_expiry_timer;
    ngx_http_cert_expiry_event.log = cycle->log;
    ngx_http_cert_expiry_event.data = &ngx_http_cert_expiry_dumb;
    ngx_http_cert_expiry_event.cancelable = 1;

    ngx_add_timer(&ngx_http_cert_expiry_event, cemcf->interval);

    return NGX_OK;
}


static void
ngx_http_cert_expiry_exit_process(ngx_cycle_t *cycle)
{
    if (ngx_http_cert_expiry_event.timer_set) {
        ngx_del_timer(&ngx_http_cert_expiry_event);
    }
}


static void *
ngx_http_cert_expiry_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_cert_expiry_main_conf_t  *cemcf;

    cemcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_cert_expiry_main_conf_t));
    if (cemcf == NULL) {
        return NULL;
    }

    cemcf->warn = NGX_CONF_UNSET;
    cemcf->interval = NGX_CONF_UNSET_MSEC;

    return cemcf;
}


static char *
ngx_http_cert_expiry_init_main_conf(ngx_conf_t *cf, void *conf)
{
    ngx_http_cert_expiry_main_conf_t  *cemcf = conf;

    /* 14d */
    ngx_conf_init_value(cemcf->warn, 14 * 86400);

    /* 12h */
    ngx_conf_init_msec_value(cemcf->interval, 12 * 60 * 60 * 1000);

    if (cemcf->interval < NGX_HTTP_CERT_EXPIRY_MIN_CHECK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"cert_expiry_check\" must be at least 1s");
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


/*
 * Collect every file named by an ssl_certificate, once.  The list is built
 * in the master, so a worker never walks the configuration for this.
 */
static ngx_int_t
ngx_http_cert_expiry_postconf(ngx_conf_t *cf)
{
    size_t                             size;
    ngx_str_t                         *values, full, data;
    ngx_uint_t                         i, j, k;
    ngx_shm_zone_t                    *shm_zone;
    ngx_http_ssl_srv_conf_t           *sscf;
    ngx_http_core_srv_conf_t         **cscfp;
    ngx_http_core_main_conf_t         *cmcf;
    ngx_http_cert_expiry_cert_t       *cert;
    ngx_http_cert_expiry_main_conf_t  *cemcf;

    cemcf = ngx_http_conf_get_module_main_conf(cf,
                                               ngx_http_cert_expiry_module);
    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    cemcf->certs = ngx_array_create(cf->pool, 4,
                                    sizeof(ngx_http_cert_expiry_cert_t));
    if (cemcf->certs == NULL) {
        return NGX_ERROR;
    }

    cemcf->skipped = ngx_array_create(cf->pool, 1,
                                      sizeof(ngx_http_cert_expiry_skip_t));
    if (cemcf->skipped == NULL) {
        return NGX_ERROR;
    }

    cscfp = cmcf->servers.elts;

    for (i = 0; i < cmcf->servers.nelts; i++) {

        sscf = cscfp[i]->ctx->srv_conf[ngx_http_ssl_module.ctx_index];

        if (sscf == NULL || sscf->certificates == NULL) {
            continue;
        }

        values = sscf->certificates->elts;

        if (sscf->certificate_values != NULL) {
            /*
             * The file name carries variables and is known only once a
             * handshake has named a server.  The literal text of the
             * directive names no file, so there is nothing to read here.
             * A variable in the key alone does the same: nginx then loads
             * every certificate of the server per handshake.
             */
            ngx_conf_log_error(NGX_LOG_INFO, cf, 0,
                               "cert_expiry: a certificate given with "
                               "variables is not watched");

            for (j = 0; j < sscf->certificates->nelts; j++) {
                if (ngx_http_cert_expiry_skip(cemcf, "variables",
                                              &values[j], cscfp[i])
                    != NGX_OK)
                {
                    return NGX_ERROR;
                }
            }

            continue;
        }

        for (j = 0; j < sscf->certificates->nelts; j++) {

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

                if (ngx_http_cert_expiry_skip(cemcf, "data", &data,
                                              cscfp[i])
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

            cert = cemcf->certs->elts;

            for (k = 0; k < cemcf->certs->nelts; k++) {
                if (cert[k].name.len == full.len
                    && ngx_strncmp(cert[k].name.data, full.data, full.len)
                       == 0)
                {
                    break;
                }
            }

            if (k < cemcf->certs->nelts) {
                cert = &cert[k];

            } else {
                cert = ngx_array_push(cemcf->certs);
                if (cert == NULL) {
                    return NGX_ERROR;
                }

                ngx_memzero(cert, sizeof(ngx_http_cert_expiry_cert_t));
                cert->name = full;
            }

            if (!cert->loaded) {
                ngx_http_cert_expiry_loaded(cert, &sscf->ssl);
            }
        }
    }

    if (!cemcf->status || cemcf->certs->nelts == 0) {
        return NGX_OK;
    }

    /*
     * One worker checks, and every worker may be asked: the result has to
     * be where all of them can read it.
     *
     * Never reused across a reload.  A worker of the old generation keeps
     * running its timer until it has served its last connection, and it
     * would go on writing its own list into a zone the new generation had
     * laid out for another one.
     */
    size = 8 * ngx_pagesize
           + ngx_align(cemcf->certs->nelts
                       * sizeof(ngx_http_cert_expiry_disk_t), ngx_pagesize);

    shm_zone = ngx_shared_memory_add(cf, &ngx_http_cert_expiry_zone, size,
                                     &ngx_http_cert_expiry_module);
    if (shm_zone == NULL) {
        return NGX_ERROR;
    }

    shm_zone->init = ngx_http_cert_expiry_init_zone;
    shm_zone->data = cemcf;
    shm_zone->noreuse = 1;

    return NGX_OK;
}


/*
 * The certificate nginx loaded from this file, found by the name nginx
 * itself hangs on every certificate it puts into a context.  That is what
 * the server presents, read at the same moment nginx read it, and it holds
 * for a server with an RSA and an ECDSA certificate as much as for one
 * with a single file.
 */
static void
ngx_http_cert_expiry_loaded(ngx_http_cert_expiry_cert_t *cert,
    ngx_ssl_t *ssl)
{
    char        *name;
    X509       **x509;
    ngx_uint_t   i;

    x509 = ssl->certs.elts;

    for (i = 0; i < ssl->certs.nelts; i++) {

        name = X509_get_ex_data(x509[i], ngx_ssl_certificate_name_index);

        if (name == NULL
            || ngx_strlen(name) != cert->name.len
            || ngx_strncmp(name, cert->name.data, cert->name.len) != 0)
        {
            continue;
        }

        if (ngx_http_cert_expiry_identify(x509[i], &cert->loaded_not_after,
                                          cert->loaded_sha256)
            == NGX_OK)
        {
            cert->loaded = 1;

        } else {
            ERR_clear_error();
        }

        return;
    }
}


/*
 * A certificate the inventory cannot cover is listed as such, with the
 * server block that names it, so that an empty inventory is never taken
 * for a complete one.
 */
static ngx_int_t
ngx_http_cert_expiry_skip(ngx_http_cert_expiry_main_conf_t *cemcf,
    char *reason, ngx_str_t *certificate, ngx_http_core_srv_conf_t *cscf)
{
    ngx_str_t                     why, file;
    ngx_uint_t                    i;
    ngx_http_cert_expiry_skip_t  *skip;

    why.data = (u_char *) reason;
    why.len = ngx_strlen(reason);

    file.data = cscf->file_name;
    file.len = file.data ? ngx_strlen(file.data) : 0;

    skip = cemcf->skipped->elts;

    for (i = 0; i < cemcf->skipped->nelts; i++) {
        if (skip[i].line == cscf->line
            && skip[i].file.data == file.data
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

    skip = ngx_array_push(cemcf->skipped);
    if (skip == NULL) {
        return NGX_ERROR;
    }

    skip->reason = why;
    skip->certificate = *certificate;
    skip->file = file;
    skip->line = cscf->line;

    return NGX_OK;
}


static ngx_int_t
ngx_http_cert_expiry_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    ngx_slab_pool_t                   *shpool;
    ngx_http_cert_expiry_main_conf_t  *cemcf;

    /* data is the previous generation's; the zone is never reused */

    cemcf = shm_zone->data;
    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;

    cemcf->shared = ngx_slab_calloc(shpool, cemcf->certs->nelts
                                        * sizeof(ngx_http_cert_expiry_disk_t));
    if (cemcf->shared == NULL) {
        return NGX_ERROR;
    }

    cemcf->shpool = shpool;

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
 * carry one sample per watched file.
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
 */
static ngx_int_t
ngx_http_cert_expiry_status_handler(ngx_http_request_t *r)
{
    u_char                            *p;
    size_t                             len;
    int64_t                            value;
    ngx_int_t                          rc;
    ngx_buf_t                         *b;
    ngx_str_t                         *name;
    ngx_uint_t                         i, f, n, present;
    ngx_chain_t                        out;
    ngx_table_elt_t                   *h;
    ngx_http_cert_expiry_disk_t       *disk;
    ngx_http_cert_expiry_cert_t       *cert;
    ngx_http_cert_expiry_skip_t       *skip;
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

    n = cemcf->certs ? cemcf->certs->nelts : 0;
    cert = n ? cemcf->certs->elts : NULL;
    disk = NULL;

    if (n) {
        disk = ngx_palloc(r->pool, n * sizeof(ngx_http_cert_expiry_disk_t));
        if (disk == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        /* a copy, so that the lock is held for that and not the writing */

        if (cemcf->shared) {
            ngx_shmtx_lock(&cemcf->shpool->mutex);
            ngx_memcpy(disk, cemcf->shared,
                       n * sizeof(ngx_http_cert_expiry_disk_t));
            ngx_shmtx_unlock(&cemcf->shpool->mutex);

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
        len += NGX_HTTP_CERT_EXPIRY_PER_FILE
               * (NGX_HTTP_CERT_EXPIRY_NAME_MAX + sizeof("{file=\"\"} \n") - 1
                  + ngx_http_cert_expiry_escaped(&cert[i].name)
                  + NGX_INT64_LEN);
    }

    skip = cemcf->skipped ? cemcf->skipped->elts : NULL;

    for (i = 0; skip && i < cemcf->skipped->nelts; i++) {
        len += NGX_HTTP_CERT_EXPIRY_NAME_MAX
               + sizeof("{reason=\"\",certificate=\"\",config_file=\"\","
                        "config_line=\"\"} 1\n") - 1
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
                            cemcf->interval / 1000, cemcf->interval % 1000);
            continue;
        }

        if (f == NGX_HTTP_CERT_EXPIRY_SKIPPED) {
            for (i = 0; skip && i < cemcf->skipped->nelts; i++) {
                p = ngx_sprintf(p, "%V{reason=\"", name);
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

            present = 1;
            value = 0;

            switch (f) {

            case NGX_HTTP_CERT_EXPIRY_LOADED:
                present = cert[i].loaded;
                value = cert[i].loaded_not_after;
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
                present = cert[i].loaded && disk[i].read != 0;
                value = ngx_memcmp(cert[i].loaded_sha256, disk[i].sha256,
                                   NGX_HTTP_CERT_EXPIRY_SHA256) != 0;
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

            p = ngx_sprintf(p, "%V{file=\"", name);
            p = ngx_http_cert_expiry_escape(p, &cert[i].name);
            p = ngx_sprintf(p, "\"} %L\n", value);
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
