#!/bin/sh
#
# Build an nginx that carries this module.  The CI workflows run this:
#
#     ci/build.sh 1.30.5 /tmp/nginx-test
#     TEST_NGINX_BINARY=/tmp/nginx-test/sbin/nginx prove -r t/
#
# usage: ci/build.sh <version> <install prefix> [mode]
#
# A version that starts with "freenginx-" builds freenginx instead, from
# freenginx.org.  It reports a version of nginx's 1.30 line and keeps a
# server's certificates and the stream TLS configuration as nginx had them
# before, so it is a build of its own and not one more nginx release.
#
#     static    the module built into the binary (the default)
#     dynamic   the module built as a loadable object
#
# CI_STREAM says what nginx gets of the stream subsystem:
#
#     ssl       --with-stream --with-stream_ssl_module (the default)
#     dynamic   --with-stream=dynamic --with-stream_ssl_module
#     plain     --with-stream, without stream_ssl
#     none      no stream at all
#
# A loadable build, and any build with a loadable stream, puts its objects
# into <install prefix>/modules; ci/modules.sh prints them in load order.
#
# nginx lands in $CI_WORK, ./ci-work by default, and is reused on a
# second run.  A warning from this module's own source fails the build.

set -eu

NGINX=${1:?nginx version missing}
PREFIX=${2:?install prefix missing}
MODE=${3:-static}
STREAM=${CI_STREAM:-ssl}

SRC=$(cd "$(dirname "$0")/.." && pwd)
WORK=${CI_WORK:-$SRC/ci-work}
JOBS=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)

case $NGINX in
freenginx-*)
	SERVER=freenginx
	NGINX=${NGINX#freenginx-}
	;;
*)
	SERVER=nginx
	;;
esac

# Every version and digest comes from one file, so a local run pins what a
# CI run pins.  Not overridable from the environment: a version and its
# digest have to move together.
PINS=$SRC/.github/versions.env
[ -r "$PINS" ] || {
	echo "ci/build.sh: cannot read $PINS" >&2
	exit 1
}
# shellcheck source=../.github/versions.env
. "$PINS"

mkdir -p "$WORK"

tarball=$WORK/$SERVER-$NGINX.tar.gz
if [ "$SERVER" = freenginx ]; then
	url=https://freenginx.org/download/freenginx-$NGINX.tar.gz
else
	url=https://nginx.org/download/nginx-$NGINX.tar.gz
fi

# The digest is looked up by version, so building another release means
# adding its pin first.  A missing pin fails the build instead of being
# waved through.
if [ "$SERVER" = freenginx ]; then
	key=FREENGINX_$(echo "$NGINX" | tr . _)_SHA256
else
	key=NGINX_$(echo "$NGINX" | tr . _)_SHA256
fi
eval "want=\${$key:-}"
if [ -z "$want" ]; then
	echo "ci/build.sh: no sha256 for $SERVER $NGINX in $PINS" >&2
	echo "ci/build.sh: harvest one with" >&2
	echo "    ci/fetch-verify.sh $url - $tarball" >&2
	exit 1
fi

"$SRC/ci/fetch-verify.sh" "$url" "$want" "$tarball"

rm -rf "$WORK/$SERVER-$NGINX"
tar xzf "$tarball" -C "$WORK"

case $MODE in
static)
	how=--add-module
	;;
dynamic)
	how=--add-dynamic-module
	;;
*)
	echo "ci/build.sh: unknown mode \"$MODE\"" >&2
	exit 2
	;;
esac

case $STREAM in
ssl)
	stream="--with-stream --with-stream_ssl_module"
	;;
dynamic)
	stream="--with-stream=dynamic --with-stream_ssl_module"
	;;
plain)
	stream=--with-stream
	;;
none)
	stream=
	;;
*)
	echo "ci/build.sh: unknown CI_STREAM \"$STREAM\"" >&2
	exit 2
	;;
esac

cd "$WORK/$SERVER-$NGINX"

# --with-http_ssl_module is required: the module reads the certificates of
# a TLS server.  The stream part is built where stream_ssl is.

# the sanitizer workflow builds through this script as well, so that
# there is one build path and not two that drift apart
set --
if [ -n "${CI_CC_OPT:-}" ]; then
	set -- "$@" --with-cc-opt="$CI_CC_OPT"
fi
if [ -n "${CI_LD_OPT:-}" ]; then
	set -- "$@" --with-ld-opt="$CI_LD_OPT"
fi

echo "== configure ($MODE, stream: $STREAM)"
# shellcheck disable=SC2086  # $stream is a list of options on purpose
./configure --prefix="$PREFIX" --with-debug --with-http_ssl_module $stream \
	"$how=$SRC" "$@" > "$WORK/configure-$SERVER-$NGINX.log" 2>&1 ||
	{ tail -30 "$WORK/configure-$SERVER-$NGINX.log"; exit 1; }

echo "== make -j$JOBS"
make -j"$JOBS" > "$WORK/make-$SERVER-$NGINX.log" 2>&1 ||
	{ tail -40 "$WORK/make-$SERVER-$NGINX.log"; exit 1; }

if grep -E "(cert_expiry_module\.c|ngx_cert_expiry\.h).*warning" "$WORK/make-$SERVER-$NGINX.log"; then
	echo "ci/build.sh: the compiler warned about this module, see above" >&2
	exit 1
fi

make install > /dev/null
"$PREFIX/sbin/nginx" -v
