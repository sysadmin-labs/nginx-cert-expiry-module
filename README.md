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
whether the two are still the same.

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
**context:** `http`

Below this much remaining time a certificate is reported at warn level.  An
expired one is reported at error level regardless of this setting, one with
more time left at info level, so a log at that level holds the full
inventory.

### `cert_expiry_check`

**syntax:** `cert_expiry_check <time>`
**default:** `12h`
**context:** `http`

How often the certificates are looked at again, at least one second.
Without it a server running for months would keep reporting the state of the
morning it started.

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

## Inventory

One sample per watched file and metric, labelled with the path as the
configuration names it after the prefix is applied.  Every value is a
gauge.

| metric | meaning |
|---|---|
| `nginx_cert_expiry_loaded_not_after_timestamp_seconds` | notAfter of the certificate nginx loaded from the file, as a Unix time.  This is what clients are served until the next reload. |
| `nginx_cert_expiry_file_not_after_timestamp_seconds` | notAfter of the certificate in the file when it was last read. |
| `nginx_cert_expiry_file_readable` | `1` if the last check could read the file, `0` if it could not.  The two `file_` values then stay those of the last successful read. |
| `nginx_cert_expiry_reload_pending` | `1` if the file held another certificate than the loaded one when it was last read: renewed, but not loaded yet. |
| `nginx_cert_expiry_last_check_timestamp_seconds` | When the file was last looked at. |
| `nginx_cert_expiry_last_success_timestamp_seconds` | When the file was last read successfully. |
| `nginx_cert_expiry_check_interval_seconds` | `cert_expiry_check`, without labels, so that a stale check is easy to spot. |
| `nginx_cert_expiry_not_inventoried` | `1` for every certificate the module cannot watch, with `reason`, `certificate` and the `config_file` and `config_line` of the server block that names it. |

```
nginx_cert_expiry_loaded_not_after_timestamp_seconds{file="/usr/local/etc/ssl/shop.crt"} 1800542833
nginx_cert_expiry_file_not_after_timestamp_seconds{file="/usr/local/etc/ssl/shop.crt"} 1808318833
nginx_cert_expiry_file_readable{file="/usr/local/etc/ssl/shop.crt"} 1
nginx_cert_expiry_reload_pending{file="/usr/local/etc/ssl/shop.crt"} 1
nginx_cert_expiry_not_inventoried{reason="variables",certificate="/usr/local/etc/ssl/$ssl_server_name.crt",config_file="/usr/local/etc/nginx/nginx.conf",config_line="57"} 1
```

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
where `cert_expiry_status` is set and a certificate is watched, and every
configuration gets a fresh one, so the workers of the old configuration
never write into the zone of the new one.

Alerting rules:

```yaml
groups:
  - name: nginx-cert-expiry
    rules:
      - alert: CertificateExpiresSoon
        expr: nginx_cert_expiry_loaded_not_after_timestamp_seconds - time() < 14 * 86400
        annotations:
          summary: "{{ $labels.file }} as loaded runs out within 14 days"

      - alert: CertificateReloadPending
        expr: nginx_cert_expiry_reload_pending == 1
        for: 1h
        annotations:
          summary: "{{ $labels.file }} was renewed on disk and is not loaded"

      - alert: CertificateFileUnreadable
        expr: nginx_cert_expiry_file_readable == 0
        for: 1h
        annotations:
          summary: "the workers cannot read {{ $labels.file }}, the disk side is blind"

      - alert: CertificateCheckStale
        expr: >
          (time() - nginx_cert_expiry_last_check_timestamp_seconds)
            > on(instance, job) group_left()
          (2 * nginx_cert_expiry_check_interval_seconds)
        annotations:
          summary: "{{ $labels.file }} has not been checked for two intervals"
```

A certificate that only root may read leaves `file_readable` at `0` for
good: the master reads it on every reload, the worker can never read it in
between, and so a renewal of such a file is not seen before the next
reload.  `CertificateFileUnreadable` says exactly that.  Making the file
readable for the group of the worker user lets the check see a renewal.

## Scope

Every file named by an `ssl_certificate` in an `http` server is read once,
however many servers share it.  A certificate of a `stream` server is not
watched.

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
no file at all.  Both are listed by `cert_expiry_status` as not
inventoried, so that an empty inventory is never mistaken for a complete
one.  `$ssl_expiry_days` still answers for those connections.  nginx knows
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
    --add-module=/path/to/nginx-cert-expiry-module
```

or as a loadable module

```sh
./configure --with-http_ssl_module \
    --add-dynamic-module=/path/to/nginx-cert-expiry-module
```

with `load_module modules/ngx_http_cert_expiry_module.so;` in the main
context.  A build without `--with-http_ssl_module` is rejected at configure
time.

## Testing

```sh
ci/build.sh 1.30.5 /tmp/nginx-test
TEST_NGINX_BINARY=/tmp/nginx-test/sbin/nginx prove -r t/
ci/expiry.sh /tmp/nginx-test/sbin/nginx
ci/reload.sh /tmp/nginx-test/sbin/nginx
PROMTOOL=/path/to/promtool ci/inventory.sh /tmp/nginx-test/sbin/nginx
```

`ci/expiry.sh` signs three certificates through a local CA, one three days
from its end, one with a year, one that expired five days ago, and reads
back what the module reports about each.

`ci/inventory.sh` needs sudo without a password: it starts the master as
root and four workers as the calling user, renews a certificate on disk,
reloads, makes one certificate root's alone, names one with variables and
one with a quote, a backslash, a line feed and a stray byte, and checks
after every step that each of the four workers gives the same answer and
that promtool accepts it.

## License

BSD 2-Clause, see [LICENSE](LICENSE).
