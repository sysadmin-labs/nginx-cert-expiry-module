# Changelog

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
