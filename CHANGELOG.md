# Changelog

## Unreleased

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
