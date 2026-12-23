# Changelog

## v0.1.4 (2026-12-23)

### Fixed

- The module did not build against freenginx: 0.1.2 and 0.1.3 stopped at
  `no member named 'certs' in 'struct ngx_ssl_s'` and at
  `ngx_stream_ssl_srv_conf_t`.  freenginx reports a version of nginx's
  1.30 line, but hangs the certificates of a context on the `SSL_CTX` and
  on one another instead of keeping them in an array, and still calls the
  TLS configuration of a stream server `ngx_stream_ssl_conf_t`.  The
  loaded certificate is now found there by walking that chain, by the
  same file name as in nginx.  Nothing changes for nginx.

### Changed

- CI: Build & Test builds the module against freenginx 1.30.4, built in
  and loadable, and runs the test suite, `ci/expiry.sh` and
  `ci/inventory.sh` there.  `ci/build.sh` takes `freenginx-<version>` for
  that and fetches from freenginx.org; the release is pinned in
  `.github/versions.env` like the nginx ones.
- The stream servers of `t/stream.t` and `ci/inventory.sh` listen with
  `ssl`.  freenginx gives a stream server an SSL context only then, so a
  stream server that names a certificate without it has loaded none, and
  `cert_expiry_status` lists its file without a loaded certificate.

## v0.1.3 (2026-12-22)

### Added

- The certificates of `stream` servers are watched like those of `http`
  servers: read in the master, checked by the same worker on the same
  timer, logged with the same lines on the same levels, one line per file
  whichever blocks name it.  A `stream` block is watched without an
  `http` block, since the list of files, the timer and the zone now live
  in a core module of their own and no longer in the http configuration.
- `cert_expiry_status` lists the stream certificates as well, the loaded
  one taken from the SSL context of the stream server.  Stream
  certificates named with variables or given as `data:` are listed as not
  inventoried, with the stream server block that names them.
- `$ssl_expiry_days` in the `stream` block, with the meaning it has in
  `http`: the days left on the certificate the handshake picked.
- `cert_expiry_warn` and `cert_expiry_check` are accepted in the `stream`
  block too, so that a configuration without an `http` block can set
  them.  One value covers every certificate; given in both blocks, the
  two have to agree.
- A loadable build makes a second object, `ngx_stream_cert_expiry_module.so`,
  loaded after `ngx_http_cert_expiry_module.so`, which keeps its name.
  With `--with-stream=dynamic` the stream part is always loadable, also
  with `--add-module`.  Loaded without the stream part, nginx says so
  once per configuration that has a `stream` block.
- CI: Build & Test runs every pinned release without stream, with stream
  and without stream_ssl, with stream_ssl and with a loadable stream,
  each built in and loadable.  `ci/build.sh` takes `CI_STREAM` for that,
  and `ci/modules.sh` prints the loadable objects in load order.
  `t/stream.t` covers the stream inventory and the settings in the stream
  block; `ci/expiry.sh`, `ci/inventory.sh` and the reload test take
  stream servers through what they take http servers through, and the
  expiry driver now runs under valgrind as well.

### Changed

- Every sample of a file and every `nginx_cert_expiry_not_inventoried`
  sample carries `context="http"` or `context="stream"`.  A file named in
  both blocks is loaded into an SSL context of each and has two loaded
  sides, and a family must not mix samples with and without the label, so
  it is on every sample, also where no stream block exists.  This changes
  the series of 0.1.2: their history ends at the upgrade and goes on
  under the new label set.  Alerting rules that select by metric name or
  by `file` keep working, but see two samples for a file named in both
  blocks; a rule that aggregates or joins by `file` needs `context` in
  its `by` or `on` list, or a `max by (file)`.  The README has the
  rules rewritten.
- `cert_expiry_check` under one second is now refused at the directive's
  own line instead of at the end of the http block.
- CI: `ci/expiry.sh` waits for each state with a deadline instead of
  sleeping a fixed second after the start, and takes a list of objects to
  load in `EXPIRY_LOAD_MODULE`, as `ci/inventory.sh` does in
  `INVENTORY_LOAD_MODULE`.

## v0.1.2 (2026-12-22)

### Added

- `cert_expiry_status` answers a location with the inventory in the
  Prometheus text format: per file the notAfter of the certificate nginx
  loaded and of the one on disk, whether the last check could read the
  file, when it last looked and when it last read it, and
  `nginx_cert_expiry_reload_pending` for a file renewed on disk but not
  loaded yet.  The loaded certificate comes from the SSL context nginx
  built, so an RSA and an ECDSA certificate of one server are told apart.
  Certificates named with variables or given as `data:` are listed as not
  inventoried, with the server block that names them.  GET and HEAD only,
  405 otherwise; access control is left to `allow`/`deny` or auth.
- The checking worker hands what it found to the others through a shared
  memory zone, so every worker answers a scrape with the same inventory.
  The zone exists only where `cert_expiry_status` is set, and is laid out
  afresh for every configuration.
- CI: `ci/inventory.sh` runs a master as root and four workers through a
  renewal on disk, a reload, a certificate only root may read and a file
  name that needs escaping, checks that every worker agrees and that
  promtool accepts every answer.  It runs in the Expiry workflow, built in
  and loadable, and under the sanitizers and valgrind.

### Fixed

- The README said a certificate given as `engine:` is not watched.  nginx
  has no such certificate: `engine:` and `store:` name keys, and a
  certificate named so is a file below the prefix, which nginx loads and
  this module has always watched.  The dead branch that looked for the
  prefix is gone.

- CI: the Test::Nginx cache is now keyed by the Perl build, not just by
  the runner OS.  When the hosted image moved to Ubuntu 26.04 the cached
  `~/perl5` tree was restored against a new interpreter and every test
  file died before its first assertion with `loadable library and perl
  binaries are mismatched`, taking Build & Test, A/UBSan and Valgrind
  down together.

## v0.1.1 (2026-10-21)

### Fixed

- A certificate more than about eleven years out was reported as expired
  where `time_t` is 32 bits, which is FreeBSD on i386.  The fence held the
  days inside `time_t`, but the remaining time is then added to the clock,
  and the clock has already eaten most of that range; the sum overflowed
  and read as a date in the past.  The sum is now held against what is left
  of `time_t` and clamped to its maximum.  Nothing changes where `time_t`
  is 64 bits.

## v0.1.0 (2026-10-20)

- First release: every file named by an `ssl_certificate` is read when the
  configuration is read and again on a timer, and reported at warn level
  when it is close to its end, at error level when it has passed it, at info
  level otherwise.
- `cert_expiry_warn` sets the threshold, `cert_expiry_check` the interval.
- `$ssl_expiry_days` reports the days left on the certificate the current
  connection was served with.
- One worker reports; a certificate whose path contains variables or is
  given as `data:` or `engine:` is left alone.
- The dates are read in the master first, where the configuration is read,
  so a certificate that only root may read is read at all; a worker that may
  read the file picks up a renewal on its own and keeps the master's date
  where it may not.
- `cert_expiry_check` must be at least one second.
- Days are rounded towards the past, so a certificate that ran out an hour
  ago reports -1 and not 0, and a notAfter too far out to fit a 32 bit
  time_t is pinned at a hundred years.
