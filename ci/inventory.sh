#!/bin/sh
#
# Drive cert_expiry_status through what an operator meets: a certificate
# renewed on disk but not yet loaded, the reload that loads it, a file the
# workers may not read, a certificate named with variables, a file name
# that needs escaping, and a scrape that lands on any of four workers.
#
# Where nginx has stream_ssl, stream servers go through the same: a file
# only a stream server names is renewed, one is root's alone, one file is
# named by an http and a stream server both, and one stream server names
# its certificate with variables.  A last reload points the stream server
# of the shared file elsewhere, after which that file has an http side
# only.
#
# t/ cannot do this.  It runs nginx as the user who runs the suite, with
# one process, and a file that only root may read needs a master that runs
# as root and workers that do not.
#
# usage: ci/inventory.sh <nginx binary>
#
# Needs sudo without a password: the master runs as root, the workers as
# the user who runs this script, so they can read the work directory but
# not the certificates that are made root's alone.
#
#     PROMTOOL             promtool(1), which has to accept every answer;
#                          "skip" leaves that check out, and says so
#     INVENTORY_LOAD_MODULE  the objects of a loadable build, space
#                          separated and in load order, as ci/modules.sh
#                          prints them
#     INVENTORY_PORT       first of the six ports used, 18600 by default
#     INVENTORY_WRAP       a command nginx runs under, e.g. valgrind
#     INVENTORY_DEADLINE   seconds any one state may take to appear, 20
#     INVENTORY_SCRAPES    scrapes per round across the workers, 200
#
# ASAN_OPTIONS and UBSAN_OPTIONS are handed through sudo when they are set.

set -eu

NGINX=${1:?path to the nginx binary missing}
SRC=$(cd "$(dirname "$0")/.." && pwd)
WORK=${CI_WORK:-$SRC/ci-work}/inventory
PORT=${INVENTORY_PORT:-18600}
DEADLINE=${INVENTORY_DEADLINE:-20}
SCRAPES=${INVENTORY_SCRAPES:-200}
PROMTOOL=${PROMTOOL:-}
LOAD=${INVENTORY_LOAD_MODULE:-}
WORKERS=4

case $NGINX in
/*) ;;
*) NGINX=$(pwd)/$NGINX ;;
esac

command -v openssl > /dev/null || { echo "openssl(1) is needed" >&2; exit 2; }
command -v curl > /dev/null || { echo "curl(1) is needed" >&2; exit 2; }
sudo -n true 2> /dev/null ||
	{ echo "ci/inventory.sh: needs sudo without a password" >&2; exit 2; }

STREAM=no
if "$NGINX" -V 2>&1 | grep -q -- '--with-stream_ssl_module'; then
	STREAM=yes
	case " $LOAD " in
	"  ") ;;
	*/ngx_stream_cert_expiry_module.so" "*) ;;
	*)
		echo "ci/inventory.sh: nginx has stream_ssl, but" \
			"INVENTORY_LOAD_MODULE does not load" \
			"ngx_stream_cert_expiry_module.so" >&2
		exit 2
		;;
	esac
fi

if [ -z "$PROMTOOL" ]; then
	echo "ci/inventory.sh: set PROMTOOL to promtool(1), or to skip" >&2
	exit 2
fi
if [ "$PROMTOOL" != skip ] && ! "$PROMTOOL" --version > /dev/null 2>&1; then
	echo "ci/inventory.sh: $PROMTOOL does not run" >&2
	exit 2
fi

# what a previous run left behind belongs to root in part
sudo rm -rf -- "$WORK"
mkdir -p "$WORK/conf" "$WORK/logs" "$WORK/certs" "$WORK/tmp"

fail=0
note() {
	echo "  $1" >&2
	fail=1
}

# notAfter of a certificate file as a Unix time; GNU date reads the
# format openssl prints
enddate() {
	date -u -d "$(openssl x509 -in "$1" -noout -enddate | cut -d= -f2)" +%s
}

selfsigned() {
	# $1 file stem, $2 days
	openssl req -x509 -newkey rsa:2048 -nodes -days "$2" \
		-keyout "$WORK/certs/$1.key" -out "$WORK/certs/$1.crt" \
		-subj "/CN=$1.test" > /dev/null 2>&1 ||
		{ echo "openssl could not make $1" >&2; exit 2; }
}

# A certificate that is renewed on disk later on, with the same key, so
# that the reload can load it.  $1 file stem, $2 days now, $3 days after.
renewable() {
	selfsigned "$1" "$2"
	openssl req -x509 -new -key "$WORK/certs/$1.key" -days "$3" \
		-out "$WORK/certs/$1.next" -subj "/CN=$1.test" > /dev/null 2>&1 ||
		{ echo "openssl could not renew $1" >&2; exit 2; }
}

# swap: renewed on disk later on
renewable swap 30 90
SWAP_OLD=$(enddate "$WORK/certs/swap.crt")
SWAP_NEW=$(enddate "$WORK/certs/swap.next")

# locked: readable by root alone, so by the master and not by a worker
selfsigned locked 45
LOCKED=$(enddate "$WORK/certs/locked.crt")

# odd: a name with a double quote, a backslash, a line feed and a byte
# that is not UTF-8, which the label has to carry and a scraper to parse
selfsigned odd 60
ODD_NAME=$(printf 'odd"b\\c\nd\377.crt')
cp "$WORK/certs/odd.crt" "$WORK/certs/$ODD_NAME"
ODD=$(enddate "$WORK/certs/odd.crt")
# as nginx reads it inside double quotes, and as the label has to show it
ODD_CONF=$(printf '%s' "$WORK/certs/" | sed 's/[\\"]/\\&/g')$(printf 'odd\\"b\\\\c\\nd\377.crt')
ODD_LABEL=$(printf '%s' "$WORK/certs/" | sed 's/[\\"]/\\&/g')$(printf 'odd\\"b\\\\c\\nd\357\277\275.crt')

echo "== certificates"
echo "  swap    notAfter $SWAP_OLD, renewed to $SWAP_NEW"
echo "  locked  notAfter $LOCKED, root 0600"
echo "  odd     notAfter $ODD"

if [ "$STREAM" = yes ]; then
	# sswap: the stream twin of swap, named by a stream server only
	renewable sswap 20 80
	SSWAP_OLD=$(enddate "$WORK/certs/sswap.crt")
	SSWAP_NEW=$(enddate "$WORK/certs/sswap.next")
	# both: named by an http and a stream server, loaded twice
	renewable both 25 85
	BOTH_OLD=$(enddate "$WORK/certs/both.crt")
	BOTH_NEW=$(enddate "$WORK/certs/both.next")
	# slocked: the stream twin of locked
	selfsigned slocked 35
	SLOCKED=$(enddate "$WORK/certs/slocked.crt")
	echo "  sswap   notAfter $SSWAP_OLD, renewed to $SSWAP_NEW, stream only"
	echo "  both    notAfter $BOTH_OLD, renewed to $BOTH_NEW, http and stream"
	echo "  slocked notAfter $SLOCKED, root 0600, stream only"
else
	echo "  no stream_ssl in this nginx, the stream part is left out"
fi

load=
for so in $LOAD; do
	load="$load
load_module $so;"
done

stream_block() {
	# $1 the file stem the stream server on PORT + 4 names
	[ "$STREAM" = yes ] || return 0
	printf 'stream {\n'
	printf '    server {\n'
	printf '        listen 127.0.0.1:%s ssl;\n' "$((PORT + 2))"
	printf '        ssl_certificate %s/certs/sswap.crt;\n' "$WORK"
	printf '        ssl_certificate_key %s/certs/sswap.key;\n' "$WORK"
	printf '        return x;\n'
	printf '    }\n'
	printf '    server {\n'
	printf '        listen 127.0.0.1:%s ssl;\n' "$((PORT + 3))"
	printf '        ssl_certificate %s/certs/slocked.crt;\n' "$WORK"
	printf '        ssl_certificate_key %s/certs/slocked.key;\n' "$WORK"
	printf '        return x;\n'
	printf '    }\n'
	printf '    server {\n'
	printf '        listen 127.0.0.1:%s ssl;\n' "$((PORT + 4))"
	printf '        ssl_certificate %s/certs/%s.crt;\n' "$WORK" "$1"
	printf '        ssl_certificate_key %s/certs/%s.key;\n' "$WORK" "$1"
	printf '        return x;\n'
	printf '    }\n'
	printf '    server { # the stream one with variables\n'
	printf '        listen 127.0.0.1:%s ssl;\n' "$((PORT + 5))"
	printf '        ssl_certificate %s/certs/$ssl_server_name.crt;\n' "$WORK"
	printf '        ssl_certificate_key %s/certs/sswap.key;\n' "$WORK"
	printf '        return x;\n'
	printf '    }\n'
	printf '}\n'
}

http_both() {
	[ "$STREAM" = yes ] || return 0
	printf '    server {\n'
	printf '        listen 127.0.0.1:%s ssl;\n' "$((PORT + 1))"
	printf '        server_name both.test;\n'
	printf '        ssl_certificate %s/certs/both.crt;\n' "$WORK"
	printf '        ssl_certificate_key %s/certs/both.key;\n' "$WORK"
	printf '    }\n'
}

configure() {
	# $1 the file stem the stream server on PORT + 4 names
	{
		printf '%s\n' "$load"
		printf 'user %s %s;\n' "$(id -un)" "$(id -gn)"
		printf 'worker_processes %s;\n' "$WORKERS"
		printf 'pid %s/logs/nginx.pid;\n' "$WORK"
		printf 'error_log %s/logs/error.log info;\n' "$WORK"
		printf 'events { worker_connections 64; }\n'
		stream_block "$1"
		printf 'http {\n'
		printf '    access_log off;\n'
		printf '    client_body_temp_path %s/tmp/body;\n' "$WORK"
		printf '    proxy_temp_path %s/tmp/proxy;\n' "$WORK"
		printf '    fastcgi_temp_path %s/tmp/fastcgi;\n' "$WORK"
		printf '    uwsgi_temp_path %s/tmp/uwsgi;\n' "$WORK"
		printf '    scgi_temp_path %s/tmp/scgi;\n' "$WORK"
		printf '    cert_expiry_check 1s;\n'
		printf '    server {\n'
		printf '        listen 127.0.0.1:%s ssl;\n' "$((PORT + 1))"
		printf '        server_name swap.test;\n'
		printf '        ssl_certificate %s/certs/swap.crt;\n' "$WORK"
		printf '        ssl_certificate_key %s/certs/swap.key;\n' "$WORK"
		printf '    }\n'
		printf '    server {\n'
		printf '        listen 127.0.0.1:%s ssl;\n' "$((PORT + 1))"
		printf '        server_name locked.test;\n'
		printf '        ssl_certificate %s/certs/locked.crt;\n' "$WORK"
		printf '        ssl_certificate_key %s/certs/locked.key;\n' "$WORK"
		printf '    }\n'
		printf '    server {\n'
		printf '        listen 127.0.0.1:%s ssl;\n' "$((PORT + 1))"
		printf '        server_name odd.test;\n'
		printf '        ssl_certificate "%s";\n' "$ODD_CONF"
		printf '        ssl_certificate_key %s/certs/odd.key;\n' "$WORK"
		printf '    }\n'
		http_both
		printf '    server { # the one with variables\n'
		printf '        listen 127.0.0.1:%s ssl;\n' "$((PORT + 1))"
		printf '        server_name var.test;\n'
		printf '        ssl_certificate %s/certs/$ssl_server_name.crt;\n' "$WORK"
		printf '        ssl_certificate_key %s/certs/swap.key;\n' "$WORK"
		printf '    }\n'
		printf '    server {\n'
		printf '        listen 127.0.0.1:%s reuseport;\n' "$PORT"
		printf '        location = /metrics {\n'
		printf '            allow 127.0.0.1;\n'
		printf '            deny all;\n'
		printf '            add_header X-Worker $pid always;\n'
		printf '            cert_expiry_status;\n'
		printf '        }\n'
		printf '    }\n'
		printf '}\n'
	} > "$WORK/conf/nginx.conf"
}

configure both

VAR_LINE=$(grep -n '# the one with variables' "$WORK/conf/nginx.conf" | cut -d: -f1)
SVAR_LINE=$(grep -n '# the stream one with variables' "$WORK/conf/nginx.conf" | cut -d: -f1)

for stem in locked slocked; do
	[ -f "$WORK/certs/$stem.crt" ] || continue
	sudo chown root:root "$WORK/certs/$stem.crt" "$WORK/certs/$stem.key"
	sudo chmod 0600 "$WORK/certs/$stem.crt" "$WORK/certs/$stem.key"
done

# sudo resets the environment, the sanitizers' options are passed on
set -- env
[ -n "${ASAN_OPTIONS:-}" ] && set -- "$@" "ASAN_OPTIONS=$ASAN_OPTIONS"
[ -n "${UBSAN_OPTIONS:-}" ] && set -- "$@" "UBSAN_OPTIONS=$UBSAN_OPTIONS"

cleanup() {
	# runs from an EXIT trap under set -e, where a failing line would
	# abort the function and become the exit status of the script
	if [ -s "$WORK/logs/nginx.pid" ]; then
		master=$(cat "$WORK/logs/nginx.pid" 2> /dev/null || true)
		if [ -n "$master" ]; then
			sudo kill -QUIT "$master" 2> /dev/null || true
			n=0
			while [ $n -lt 300 ] && sudo kill -0 "$master" 2> /dev/null; do
				sleep 0.1
				n=$((n + 1))
			done
		fi
	fi
	sudo chown -R "$(id -u):$(id -g)" "$WORK" 2> /dev/null || true
}
trap cleanup EXIT INT TERM

# shellcheck disable=SC2086  # INVENTORY_WRAP is a command line on purpose
sudo "$@" ${INVENTORY_WRAP:-} "$NGINX" -p "$WORK" -c conf/nginx.conf

URL=http://127.0.0.1:$PORT/metrics
BODY=

scrape() {
	BODY=$(curl -s --max-time 5 "$URL" 2> /dev/null || true)
}

# The value of one sample of $BODY: $1 metric, $2 the block, http or
# stream, $3 the file as the label writes it.
value() {
	printf '%s\n' "$BODY" | grep -F "$1{context=\"$2\",file=\"$3\"} " |
		sed 's/.* //'
}

# true when the sample $1 of the block $2 for the file $3 is $4
is() {
	[ "$(value "$1" "$2" "$3")" = "$4" ]
}

# true when no family has a sample of the block $1 for the file $2
absent() {
	! printf '%s\n' "$BODY" | grep -qF "{context=\"$1\",file=\"$2\"}"
}

# Scrape until the condition holds, at most $DEADLINE seconds.  The
# condition is a command; it reads $BODY.
await() {
	end=$(($(date +%s) + DEADLINE))
	while :; do
		scrape
		"$@" && return 0
		[ "$(date +%s)" -lt "$end" ] || return 1
		sleep 0.2
	done
}

answers() {
	[ -n "$BODY" ]
}

checked_after() {
	# $1 the block, $2 the file, $3 the time the check has to pass
	[ "$(value "$CHECKED" "$1" "$2")" -gt "$3" ] 2> /dev/null
}

# none of the given processes is left
gone() {
	for p in "$@"; do
		sudo kill -0 "$p" 2> /dev/null && return 1
	done
	return 0
}

LOADED=nginx_cert_expiry_loaded_not_after_timestamp_seconds
ONDISK=nginx_cert_expiry_file_not_after_timestamp_seconds
READABLE=nginx_cert_expiry_file_readable
PENDING=nginx_cert_expiry_reload_pending
CHECKED=nginx_cert_expiry_last_check_timestamp_seconds
SUCCESS=nginx_cert_expiry_last_success_timestamp_seconds

SWAP=$WORK/certs/swap.crt
LOCK=$WORK/certs/locked.crt
SSWAP=$WORK/certs/sswap.crt
SLOCK=$WORK/certs/slocked.crt
BOTH=$WORK/certs/both.crt

lint() {
	# $1 what is being linted; the body is in $BODY
	if [ "$PROMTOOL" = skip ]; then
		return 0
	fi
	if out=$(printf '%s\n' "$BODY" | "$PROMTOOL" check metrics 2>&1); then
		echo "  promtool accepts the answer $1"
	else
		note "promtool rejects the answer $1:"
		printf '%s\n' "$out" | sed 's/^/    /' >&2
	fi
}

# Every worker has to give the same inventory.  The two times a check
# moves are left out of the comparison: the check runs every second, and
# a round of scrapes takes longer than that.
across_workers() {
	# $1 what state this round is taken in
	: > "$WORK/round"
	i=0
	while [ $i -lt "$SCRAPES" ]; do
		rm -f "$WORK/head" "$WORK/body"
		curl -s --max-time 5 -D "$WORK/head" -o "$WORK/body" "$URL" || true
		pid=$(tr -d '\r' < "$WORK/head" | sed -n 's/^[Xx]-[Ww]orker: //p')
		sum=$(grep -v -e "^$CHECKED" -e "^$SUCCESS" "$WORK/body" | cksum)
		echo "${pid:-none} $sum" >> "$WORK/round"
		i=$((i + 1))
	done
	ROUND_PIDS=$(cut -d' ' -f1 "$WORK/round" | sort -u | grep -v none || true)
	pids=$(echo "$ROUND_PIDS" | grep -c . || true)
	sums=$(cut -d' ' -f2- "$WORK/round" | sort -u | wc -l | tr -d ' ')
	echo "  $SCRAPES scrapes $1: $pids worker(s) answered, $sums distinct inventory"
	[ "$pids" = "$WORKERS" ] ||
		note "only $pids of $WORKERS workers were reached"
	[ "$sums" = 1 ] || {
		note "the workers do not agree $1"
		sort "$WORK/round" | uniq -c | sed 's/^/    /' >&2
	}
}

# A file nobody touched: loaded and on disk are $3, nothing is pending.
# $1 the block, $2 the file.
untouched() {
	await is "$ONDISK" "$1" "$2" "$3" ||
		note "$1 $2: on disk $(value "$ONDISK" "$1" "$2"), expected $3"
	is "$LOADED" "$1" "$2" "$3" ||
		note "$1 $2: loaded $(value "$LOADED" "$1" "$2"), expected $3"
	is "$PENDING" "$1" "$2" 0 ||
		note "$1 $2: a reload is pending for a file nobody touched"
	is "$READABLE" "$1" "$2" 1 ||
		note "$1 $2: not readable"
}

# A file root alone may read.  $1 the block, $2 the file, $3 its notAfter.
root_only() {
	await is "$READABLE" "$1" "$2" 0 ||
		note "$1 $2: readable stays $(value "$READABLE" "$1" "$2") for a file only root may read"
	first=$(value "$SUCCESS" "$1" "$2")
	seen=$(value "$CHECKED" "$1" "$2")
	await checked_after "$1" "$2" "$seen" ||
		note "$1 $2: the check did not run again"
	echo "  $1: last check $(value "$CHECKED" "$1" "$2"), last success $first"
	is "$SUCCESS" "$1" "$2" "$first" ||
		note "$1 $2: the last success moved to $(value "$SUCCESS" "$1" "$2") although no read succeeded"
	[ "$(value "$CHECKED" "$1" "$2")" -gt "$first" ] 2> /dev/null ||
		note "$1 $2: the last check is not later than the last success"
	is "$LOADED" "$1" "$2" "$3" ||
		note "$1 $2: loaded $(value "$LOADED" "$1" "$2"), expected $3"
	is "$ONDISK" "$1" "$2" "$3" ||
		note "$1 $2: the master's read is lost: $(value "$ONDISK" "$1" "$2"), expected $3"
	is "$PENDING" "$1" "$2" 0 ||
		note "$1 $2: a reload is pending"
}

# Renewed on disk, not loaded yet.  $1 block, $2 file, $3 old, $4 new.
renewed() {
	await is "$ONDISK" "$1" "$2" "$4" ||
		note "$1 $2: on disk stays $(value "$ONDISK" "$1" "$2"), expected $4"
	is "$LOADED" "$1" "$2" "$3" ||
		note "$1 $2: loaded $(value "$LOADED" "$1" "$2") moved without a reload, expected $3"
	is "$PENDING" "$1" "$2" 1 ||
		note "$1 $2: pending $(value "$PENDING" "$1" "$2"), expected 1"
	echo "  $1 $(basename "$2"): on disk $(value "$ONDISK" "$1" "$2"), loaded $(value "$LOADED" "$1" "$2"), pending $(value "$PENDING" "$1" "$2")"
}

# Loaded by the reload.  $1 block, $2 file, $3 new.
reloaded() {
	await is "$LOADED" "$1" "$2" "$3" ||
		note "$1 $2: loaded $(value "$LOADED" "$1" "$2") after the reload, expected $3"
	is "$ONDISK" "$1" "$2" "$3" ||
		note "$1 $2: on disk $(value "$ONDISK" "$1" "$2"), expected $3"
	is "$PENDING" "$1" "$2" 0 ||
		note "$1 $2: pending $(value "$PENDING" "$1" "$2") after the reload, expected 0"
	echo "  $1 $(basename "$2"): on disk $(value "$ONDISK" "$1" "$2"), loaded $(value "$LOADED" "$1" "$2"), pending $(value "$PENDING" "$1" "$2")"
}

# $1 the block, $2 the line of the server block
variables_listed() {
	if printf '%s\n' "$BODY" |
		grep -F "nginx_cert_expiry_not_inventoried{context=\"$1\",reason=\"variables\"," |
		grep -F "certificate=\"$WORK/certs/\$ssl_server_name.crt\"" |
		grep -F "config_file=\"$WORK/conf/nginx.conf\"" |
		grep -qF "config_line=\"$2\"} 1"
	then
		echo "  $1: listed, with the server block on line $2"
	else
		note "$1: not listed as not inventoried, or not with line $2"
		printf '%s\n' "$BODY" | grep not_inventoried | sed 's/^/    /' >&2
	fi
}

# reload and wait for the old generation to leave
reload() {
	# the workers that answered the last round are the old generation;
	# once they are gone, every answer comes from the new one
	generation=$ROUND_PIDS
	sudo kill -HUP "$MASTER"
	# shellcheck disable=SC2086  # one pid per word
	await gone $generation ||
		note "the old generation of workers is still there after ${DEADLINE}s"
}

echo "== nginx answers"
await answers || { note "no answer from $URL within ${DEADLINE}s"; exit 1; }
MASTER=$(cat "$WORK/logs/nginx.pid")
echo "  master $MASTER"
lint "at start"

echo "== swap.crt as loaded"
untouched http "$SWAP" "$SWAP_OLD"

echo "== locked.crt: root 0600, the workers may not read it"
root_only http "$LOCK" "$LOCKED"

echo "== a certificate named with variables"
variables_listed http "$VAR_LINE"
printf '%s\n' "$BODY" | grep -q 'ssl_server_name.crt"}' &&
	note "the certificate with variables appears as a watched file"

echo "== a file name that needs escaping"
if is "$LOADED" http "$ODD_LABEL" "$ODD"; then
	echo "  escaped, and loaded $ODD"
else
	note "no sample with the escaped label for the odd file name"
	printf '%s\n' "$BODY" | grep -F 'odd' | sed 's/^/    /' >&2
fi

if [ "$STREAM" = yes ]; then
	echo "== sswap.crt, named by a stream server only"
	untouched stream "$SSWAP" "$SSWAP_OLD"
	absent http "$SSWAP" || note "sswap.crt has an http side"

	echo "== slocked.crt: root 0600, stream only"
	root_only stream "$SLOCK" "$SLOCKED"

	echo "== both.crt, named by an http and a stream server"
	untouched http "$BOTH" "$BOTH_OLD"
	untouched stream "$BOTH" "$BOTH_OLD"

	echo "== a stream certificate named with variables"
	variables_listed stream "$SVAR_LINE"
fi

echo "== every worker, before the renewal"
across_workers "before the renewal"

echo "== renewed on disk, no reload"
for stem in swap sswap both; do
	[ -f "$WORK/certs/$stem.next" ] || continue
	cp "$WORK/certs/$stem.next" "$WORK/certs/$stem.tmp"
	mv "$WORK/certs/$stem.tmp" "$WORK/certs/$stem.crt"
done
renewed http "$SWAP" "$SWAP_OLD" "$SWAP_NEW"
if [ "$STREAM" = yes ]; then
	renewed stream "$SSWAP" "$SSWAP_OLD" "$SSWAP_NEW"
	renewed http "$BOTH" "$BOTH_OLD" "$BOTH_NEW"
	renewed stream "$BOTH" "$BOTH_OLD" "$BOTH_NEW"
	is "$PENDING" stream "$SLOCK" 0 ||
		note "slocked.crt is pending without a renewal"
fi
is "$PENDING" http "$LOCK" 0 || note "locked.crt is pending without a renewal"
lint "with a reload pending"
across_workers "with a reload pending"

echo "== reload"
reload
reloaded http "$SWAP" "$SWAP_NEW"
await is "$READABLE" http "$LOCK" 0 ||
	note "locked.crt reads as readable after the reload"
is "$LOADED" http "$LOCK" "$LOCKED" ||
	note "loaded locked.crt $(value "$LOADED" http "$LOCK") after the reload, expected $LOCKED"
if [ "$STREAM" = yes ]; then
	reloaded stream "$SSWAP" "$SSWAP_NEW"
	reloaded http "$BOTH" "$BOTH_NEW"
	reloaded stream "$BOTH" "$BOTH_NEW"
	await is "$READABLE" stream "$SLOCK" 0 ||
		note "slocked.crt reads as readable after the reload"
	is "$LOADED" stream "$SLOCK" "$SLOCKED" ||
		note "loaded slocked.crt $(value "$LOADED" stream "$SLOCK") after the reload, expected $SLOCKED"
fi
lint "after the reload"
across_workers "after the reload"

if [ "$STREAM" = yes ]; then
	# A reload reads both blocks at once, so it cannot load the file into
	# one of them and not the other.  What it can change is which blocks
	# name the file, and the samples have to follow.
	echo "== reload with the stream server of both.crt on sswap.crt"
	configure sswap
	reload
	await absent stream "$BOTH" ||
		note "both.crt keeps a stream side after the stream server left it"
	is "$LOADED" http "$BOTH" "$BOTH_NEW" ||
		note "http both.crt: loaded $(value "$LOADED" http "$BOTH"), expected $BOTH_NEW"
	is "$LOADED" stream "$SSWAP" "$SSWAP_NEW" ||
		note "stream sswap.crt: loaded $(value "$LOADED" stream "$SSWAP"), expected $SSWAP_NEW"
	echo "  both.crt: $(printf '%s\n' "$BODY" | grep -cF "file=\"$BOTH\"}") sample(s), all http"
	# the master read the root-only files again, and they read as
	# readable until the checking worker has looked at them itself
	await is "$READABLE" http "$LOCK" 0 ||
		note "locked.crt reads as readable after the reload"
	await is "$READABLE" stream "$SLOCK" 0 ||
		note "slocked.crt reads as readable after the reload"
	lint "with both.crt in http only"
	across_workers "with both.crt in http only"
fi

echo "== only GET and HEAD"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST --data x "$URL" || true)
[ "$code" = 405 ] || note "POST answered $code, expected 405"
code=$(curl -s -o /dev/null -w '%{http_code}' -I "$URL" || true)
[ "$code" = 200 ] || note "HEAD answered $code, expected 200"
echo "  POST and HEAD answered as expected"

echo "== error log"
if grep -qE '\[(alert|crit|emerg)\]|exited on signal' "$WORK/logs/error.log"; then
	note "the error log complains"
	grep -E '\[(alert|crit|emerg)\]|exited on signal' "$WORK/logs/error.log" |
		head -5 >&2
else
	echo "  clean"
fi

[ "$fail" -eq 0 ] || { echo "ci/inventory.sh: failed" >&2; exit 1; }
echo "ci/inventory.sh: ok"
