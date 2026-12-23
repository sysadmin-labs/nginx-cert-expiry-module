# nginx-cert-expiry-module

[![Build&Test][build-test-badge]][build-test-link]
[![Expiry][expiry-badge]][expiry-link]
[![FreeBSD][freebsd-badge]][freebsd-link]
[![A/UBSan][sanitizers-badge]][sanitizers-link]
[![Valgrind][valgrind-badge]][valgrind-link]
[![Reload][reload-badge]][reload-link]
[![CodeQL][codeql-badge]][codeql-link]
[![Lint][lint-badge]][lint-link]

[build-test-badge]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/build-test.yml/badge.svg
[build-test-link]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/build-test.yml
[expiry-badge]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/expiry.yml/badge.svg
[expiry-link]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/expiry.yml
[freebsd-badge]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/freebsd.yml/badge.svg
[freebsd-link]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/freebsd.yml
[sanitizers-badge]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/sanitizers.yml/badge.svg
[sanitizers-link]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/sanitizers.yml
[valgrind-badge]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/valgrind.yml/badge.svg
[valgrind-link]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/valgrind.yml
[reload-badge]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/reload.yml/badge.svg
[reload-link]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/reload.yml
[codeql-badge]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/codeql.yml/badge.svg
[codeql-link]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/codeql.yml
[lint-badge]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/lint.yml/badge.svg
[lint-link]: https://github.com/sysadmin-labs/nginx-cert-expiry-module/actions/workflows/lint.yml

Warns in the error log before a certificate runs out, provides the days
left as a variable, and answers a scraper with the inventory of every
certificate: when the loaded one runs out, when the one on disk does, and
whether the two are still the same.  The certificates of `http` and of
`stream` servers alike.

nginx says nothing about an expiring certificate.  It loads the file, serves
it until the last second and then presents a certificate the client refuses,
so an ACME client that stopped renewing weeks ago stays invisible until that
moment.

## Synopsis

```nginx
http {
    cert_expiry_warn  14d;
    cert_expiry_check 12h;

    server {
        listen 443 ssl;
        ssl_certificate     /usr/local/etc/ssl/shop.crt;
        ssl_certificate_key /usr/local/etc/ssl/shop.key;

        location = /cert-days {
            allow 127.0.0.1;
            deny all;
            return 200 "$ssl_expiry_days\n";
        }
    }

    server {
        listen 127.0.0.1:9145;

        location = /metrics {
            allow 127.0.0.1;
            allow 192.0.2.10;       # the Prometheus server
            deny all;
            cert_expiry_status;
        }
    }
}

stream {
    log_format tls "$remote_addr $ssl_expiry_days";

    server {
        listen 993 ssl;
        ssl_certificate     /usr/local/etc/ssl/imap.crt;
        ssl_certificate_key /usr/local/etc/ssl/imap.key;
        access_log /var/log/nginx/imap.log tls;
        proxy_pass 127.0.0.1:143;
    }
}
```

The error log then carries, at worker start and on every check:

```
[warn] certificate "/usr/local/etc/ssl/shop.crt" expires in 9 days
[error] certificate "/usr/local/etc/ssl/old.crt" expired 5 days ago
[info] certificate "/usr/local/etc/ssl/other.crt" is good for 71 more days
```

## Directives

### `cert_expiry_warn`

**syntax:** `cert_expiry_warn <time>`
**default:** `14d`
**context:** `http`, `stream`

Below this much remaining time a certificate is reported at warn level.  An
expired one is reported at error level regardless of this setting, one with
more time left at info level, so a log at that level holds the full
inventory.

### `cert_expiry_check`

**syntax:** `cert_expiry_check <time>`
**default:** `12h`
**context:** `http`, `stream`

How often the certificates are looked at again, at least one second.
Without it a server running for months would keep reporting the state of the
morning it started.

Both settings hold for every certificate, of `http` and `stream` servers
alike: one worker checks them all on one timer.  Either block may carry
them, so that a configuration without an `http` block can set them too.
Given in both, they have to be the same, and a different value is refused
when the configuration is read:

```
[emerg] "cert_expiry_check" differs from the one in the http block, one value covers every certificate
```

### `cert_expiry_status`

**syntax:** `cert_expiry_status`
**default:** none
**context:** `location`

Answers the location with the inventory in the Prometheus text format
0.0.4, `Content-Type: text/plain; version=0.0.4`.  GET and HEAD only,
anything else gets `405` with `Allow: GET, HEAD`.  Nothing answers with the
inventory where the directive is not set.

The module does not restrict access itself.  The inventory names every
certificate path in the configuration and the line of every server block
that carries one with variables, so put it behind `allow`/`deny`, `auth_basic`
or a listener that only the scraper reaches, as in the synopsis.

The answer is made from what the last check found and never reads a file
itself, so a scrape costs no disk access however often it comes.

## Variables

### `$ssl_expiry_days`

Days left on the certificate the current connection was served with, which
is the one OpenSSL picked rather than the first one configured, the
difference being visible on a server carrying an RSA and an ECDSA
certificate at once.  Negative once the certificate has run out, and rounded
towards the past, so a certificate that expired an hour ago reports `-1` and
never `0`.  Not found on a connection without TLS, which a log format shows
as `-`.

The same in a `stream` block, for the session: a `log_format` there can
carry it, and so can `return` or anything else that takes variables.

## Inventory

One sample per watched file, block and metric, labelled with the path as
the configuration names it after the prefix is applied and with
`context`, `http` or `stream`, for the block whose servers name it.  Every
value is a gauge.

| metric | meaning |
|---|---|
| `nginx_cert_expiry_loaded_not_after_timestamp_seconds` | notAfter of the certificate nginx loaded from the file, as a Unix time.  This is what clients are served until the next reload. |
| `nginx_cert_expiry_file_not_after_timestamp_seconds` | notAfter of the certificate in the file when it was last read. |
| `nginx_cert_expiry_file_readable` | `1` if the last check could read the file, `0` if it could not.  The two `file_` values then stay those of the last successful read. |
| `nginx_cert_expiry_reload_pending` | `1` if the file held another certificate than the loaded one when it was last read: renewed, but not loaded yet. |
| `nginx_cert_expiry_last_check_timestamp_seconds` | When the file was last looked at. |
| `nginx_cert_expiry_last_success_timestamp_seconds` | When the file was last read successfully. |
| `nginx_cert_expiry_check_interval_seconds` | `cert_expiry_check`, without labels, so that a stale check is easy to spot. |
| `nginx_cert_expiry_not_inventoried` | `1` for every certificate the module cannot watch, with `context`, `reason`, `certificate` and the `config_file` and `config_line` of the server block that names it. |

```
nginx_cert_expiry_loaded_not_after_timestamp_seconds{context="http",file="/usr/local/etc/ssl/shop.crt"} 1800542833
nginx_cert_expiry_loaded_not_after_timestamp_seconds{context="stream",file="/usr/local/etc/ssl/shop.crt"} 1800542833
nginx_cert_expiry_file_not_after_timestamp_seconds{context="http",file="/usr/local/etc/ssl/shop.crt"} 1808318833
nginx_cert_expiry_file_not_after_timestamp_seconds{context="stream",file="/usr/local/etc/ssl/shop.crt"} 1808318833
nginx_cert_expiry_file_readable{context="http",file="/usr/local/etc/ssl/shop.crt"} 1
nginx_cert_expiry_file_readable{context="stream",file="/usr/local/etc/ssl/shop.crt"} 1
nginx_cert_expiry_reload_pending{context="http",file="/usr/local/etc/ssl/shop.crt"} 1
nginx_cert_expiry_reload_pending{context="stream",file="/usr/local/etc/ssl/shop.crt"} 1
nginx_cert_expiry_not_inventoried{context="stream",reason="variables",certificate="/usr/local/etc/ssl/$ssl_server_name.crt",config_file="/usr/local/etc/nginx/nginx.conf",config_line="57"} 1
```

A file named by an `http` and by a `stream` server is loaded twice, into an
SSL context of each block, so it has two loaded sides and gets a sample of
each.  The disk side is the same read for both and is written for both:
every family of a file then carries the same labels, and
`file_not_after - loaded_not_after` matches sample for sample without
`on()` or `group_left`.  A file named in one block only has the samples of
that block.

A reload reads both blocks at once and loads the file into both from the
same read, so the two loaded sides of one file do not drift apart.  What a
reload can change is which blocks name the file; the samples of a block
that no longer names it are gone after the reload.

The loaded certificate is taken from the SSL context nginx built, by the
name nginx gives every certificate it loads, and not from a read of the
file next to it: it is what the server presents, read at the moment nginx
read it, and on a server with an RSA and an ECDSA certificate each file is
matched with its own.  A reload is pending when the certificate in the
file differs from the loaded one as a whole, by its SHA-256, so a reissue
that keeps the notAfter still counts.

The `reason` of a certificate that is not inventoried is `variables` for a
server whose `ssl_certificate` or `ssl_certificate_key` carries variables,
since nginx then loads its certificates per handshake, and `data` for one
given inline as `data:`, of which only that prefix is shown.

Label values are escaped as the format asks, a backslash, a double quote
and a line feed, and a byte of a path that is not UTF-8 is shown as U+FFFD,
so that an odd file name cannot break the answer.

One worker checks, as it is the one that logs, and writes what it found to
a small shared memory zone that every worker answers from, so a scrape
gets the same inventory whichever worker takes it.  The zone exists only
where `cert_expiry_status` is set, and every configuration gets a fresh
one, so the workers of the old configuration never write into the zone of
the new one.

`cert_expiry_status` is an `http` location, and it lists the certificates
of the `stream` servers of the same configuration.  A configuration
without an `http` block still logs, but has no inventory to scrape.

Alerting rules:

```yaml
groups:
  - name: nginx-cert-expiry
    rules:
      - alert: CertificateExpiresSoon
        expr: nginx_cert_expiry_loaded_not_after_timestamp_seconds - time() < 14 * 86400
        annotations:
          summary: "{{ $labels.file }} as loaded into {{ $labels.context }} runs out within 14 days"

      - alert: CertificateReloadPending
        expr: nginx_cert_expiry_reload_pending == 1
        for: 1h
        annotations:
          summary: "{{ $labels.file }} was renewed on disk and is not loaded into {{ $labels.context }}"

      # the disk side is the same for both blocks, so one alert per file
      - alert: CertificateFileUnreadable
        expr: max by (instance, job, file) (nginx_cert_expiry_file_readable) == 0
        for: 1h
        annotations:
          summary: "the workers cannot read {{ $labels.file }}, the disk side is blind"

      - alert: CertificateCheckStale
        expr: >
          max by (instance, job, file)
            (time() - nginx_cert_expiry_last_check_timestamp_seconds)
            > on(instance, job) group_left()
          (2 * nginx_cert_expiry_check_interval_seconds)
        annotations:
          summary: "{{ $labels.file }} has not been checked for two intervals"
```

The first two keep one alert per block, since each block has a loaded
side of its own.  Rules written for 0.1.2, before the `context` label,
still select the same samples, but now see two of them for a file named in
both blocks: a rule that aggregates or joins by `file` needs `context` in
its `by` or `on` list, or a `max by (file)` as above.

A certificate that only root may read leaves `file_readable` at `0` for
good: the master reads it on every reload, the worker can never read it in
between, and so a renewal of such a file is not seen before the next
reload.  `CertificateFileUnreadable` says exactly that.  Making the file
readable for the group of the worker user lets the check see a renewal.

## Scope

Every file named by an `ssl_certificate` in an `http` or a `stream` server
is read once, however many servers of either block share it.  The log
lines are the same for both, one per file, and come from the same worker
on the same timer.  A `stream` block is watched without an `http` block,
and an `http` block without `cert_expiry_status`: the log lines do not
depend on the inventory.

The dates are read first by the master process, when the configuration is
read: that is where the privileges of the user who started nginx still
apply, and a certificate on disk is commonly readable by root alone, while a
worker runs as an unprivileged user.  On every check the worker reads the
files again and takes the new dates where it may; where it may not, the
dates from the master stand and it says so at info level.  A renewal is
therefore noticed on the next check if the worker can read the file, and
after a reload if it cannot.

A date more than 24000 days out, which is what a 32 bit `time_t` still
holds, is reported as being on that fence.

Not watched, and noted at info level when the configuration is read: a
certificate whose path contains variables, since the file is known only once
a handshake has named a server, and one given as `data:`, since that names
no file at all, in `http` and `stream` servers alike.  Both are listed by
`cert_expiry_status` as not inventoried, so that an empty inventory is
never mistaken for a complete one.  `$ssl_expiry_days` still answers for
those connections.  nginx knows
`engine:` and `store:` for keys only; a certificate named so is a file of
that name below the prefix, nginx loads it as one, and it is watched like
any other.

One worker reports and checks.  Every worker writing the same line would
multiply it by the number of workers; the other workers answer the
inventory from what the checking one found.

A file that cannot be read, holds no PEM certificate or carries no readable
`notAfter` is reported when the configuration is read, so at startup and on
every reload, and at info level on every check that cannot read it:

```
[error] cert_expiry: cannot open "/usr/local/etc/ssl/shop.crt"
[error] cert_expiry: "/usr/local/etc/ssl/shop.crt" holds no PEM certificate
[error] cert_expiry: "/usr/local/etc/ssl/shop.crt" has no readable notAfter
```

## Building

The module requires an nginx with TLS:

```sh
./configure --with-http_ssl_module \
    --with-stream --with-stream_ssl_module \
    --add-module=/path/to/nginx-cert-expiry-module
```

or as a loadable module

```sh
./configure --with-http_ssl_module \
    --with-stream --with-stream_ssl_module \
    --add-dynamic-module=/path/to/nginx-cert-expiry-module
```

freenginx is built against in the same way.  A stream server there has an
SSL context only where its `listen` carries `ssl`, so the certificate of a
stream server without it is not loaded, and is listed without a loaded
certificate.

The stream part is built where nginx has `--with-stream_ssl_module`, and
left out otherwise; a build without stream, or with stream and without
stream_ssl, carries the http part alone.  A build without
`--with-http_ssl_module` is rejected at configure time, also when it has
stream_ssl: the part both blocks share is built with the http part, the
inventory is answered over http, and an nginx with TLS in `stream` but not
in `http` would need a second layout of the loadable objects for a build
that is rare.

A loadable build makes two objects, loaded in this order:

```nginx
load_module modules/ngx_http_cert_expiry_module.so;
load_module modules/ngx_stream_cert_expiry_module.so;
```

The first one is the http part together with the part both share, and it
keeps the name it had before there was a stream part, so a configuration
written for an earlier release loads unchanged.  The second one is the
stream part and needs the first.  A stream built as loadable,
`--with-stream=dynamic`, cannot carry a module built into the binary, so
the stream part is then always a loadable object, also with
`--add-module`, and is loaded after `ngx_stream_module.so`:

```nginx
load_module modules/ngx_stream_module.so;
load_module modules/ngx_http_cert_expiry_module.so;   # unless built in
load_module modules/ngx_stream_cert_expiry_module.so;
```

Loaded without the stream part, nginx says so once per configuration where
a `stream` block exists, since its certificates would go unwatched:

```
[warn] cert_expiry: ngx_stream_cert_expiry_module is not loaded, the certificates of the stream block are not watched
```

## Testing

```sh
ci/build.sh 1.30.5 /tmp/nginx-test
TEST_NGINX_BINARY=/tmp/nginx-test/sbin/nginx prove -r t/
ci/expiry.sh /tmp/nginx-test/sbin/nginx
ci/reload.sh /tmp/nginx-test/sbin/nginx
PROMTOOL=/path/to/promtool ci/inventory.sh /tmp/nginx-test/sbin/nginx
```

`ci/build.sh freenginx-1.30.4 /tmp/freenginx-test` builds freenginx
instead, from freenginx.org.

`ci/build.sh` takes `CI_STREAM=ssl|dynamic|plain|none` for the stream
part of the build, `ssl` by default, and `ci/modules.sh` prints the
loadable objects of a build in load order, for `TEST_NGINX_LOAD_MODULES`
and the drivers.

`ci/expiry.sh` signs three certificates through a local CA, one three days
from its end, one with a year, one that expired five days ago, and reads
back what the module reports about each.  Where nginx has stream_ssl it
does the same for stream servers, reads `$ssl_expiry_days` from the log of
a stream server carrying an RSA and an ECDSA certificate, once over each,
and runs a configuration that has a stream block and no http block.

`ci/inventory.sh` needs sudo without a password: it starts the master as
root and four workers as the calling user, renews a certificate on disk,
reloads, makes one certificate root's alone, names one with variables and
one with a quote, a backslash, a line feed and a stray byte, and checks
after every step that each of the four workers gives the same answer and
that promtool accepts it.  Where nginx has stream_ssl, stream servers go
through the same, one file is named by an http and a stream server both,
and a last reload takes that file away from the stream server.

## License

BSD 2-Clause, see [LICENSE](LICENSE).
