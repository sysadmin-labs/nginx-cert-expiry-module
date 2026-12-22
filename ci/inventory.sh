#!/bin/sh
#
# Drive cert_expiry_status through what an operator meets: a certificate
# renewed on disk but not yet loaded, the reload that loads it, a file the
# workers may not read, a certificate named with variables, a file name
# that needs escaping, and a scrape that lands on any of four workers.
#
# t/ cannot do this.  It runs nginx as the user who runs the suite, with
# one process, and a file that only root may read needs a master that runs
# as root and workers that do not.
#
# usage: ci/inventory.sh <nginx binary>
#
# Needs sudo without a password: the master runs as root, the workers as
# the user who runs this script, so they can read the work directory but
# not the one certificate that is made root's alone.
#
#     PROMTOOL             promtool(1), which has to accept every answer;
#                          "skip" leaves that check out, and says so
#     INVENTORY_LOAD_MODULE  path to ngx_http_cert_expiry_module.so, to
#                          test a loadable build
#     INVENTORY_PORT       first of the two ports used, 18600 by default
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
WORKERS=4

case $NGINX in
/*) ;;
*) NGINX=$(pwd)/$NGINX ;;
esac

command -v openssl > /dev/null || { echo "openssl(1) is needed" >&2; exit 2; }
command -v curl > /dev/null || { echo "curl(1) is needed" >&2; exit 2; }
sudo -n true 2> /dev/null ||
	{ echo "ci/inventory.sh: needs sudo without a password" >&2; exit 2; }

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

# swap: renewed on disk later on, with the same key, so that the reload
# can load it
selfsigned swap 30
SWAP_OLD=$(enddate "$WORK/certs/swap.crt")
openssl req -x509 -new -key "$WORK/certs/swap.key" -days 90 \
	-out "$WORK/certs/swap.next" -subj "/CN=swap.test" > /dev/null 2>&1 ||
	{ echo "openssl could not renew swap" >&2; exit 2; }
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
echo "  swap   notAfter $SWAP_OLD, renewed to $SWAP_NEW"
echo "  locked notAfter $LOCKED, root 0600"
echo "  odd    notAfter $ODD"

load=
[ -n "${INVENTORY_LOAD_MODULE:-}" ] && load="load_module $INVENTORY_LOAD_MODULE;"

{
	printf '%s\n' "$load"
	printf 'user %s %s;\n' "$(id -un)" "$(id -gn)"
	printf 'worker_processes %s;\n' "$WORKERS"
	printf 'pid %s/logs/nginx.pid;\n' "$WORK"
	printf 'error_log %s/logs/error.log info;\n' "$WORK"
	printf 'events { worker_connections 64; }\n'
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

VAR_LINE=$(grep -n 'the one with variables' "$WORK/conf/nginx.conf" | cut -d: -f1)

sudo chown root:root "$WORK/certs/locked.crt" "$WORK/certs/locked.key"
sudo chmod 0600 "$WORK/certs/locked.crt" "$WORK/certs/locked.key"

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

# the value of one sample of $BODY: $1 metric, $2 label value as written
value() {
	printf '%s\n' "$BODY" | grep -F "$1{file=\"$2\"} " | sed 's/.* //'
}

# true when the sample $1 for the file $2 is $3
is() {
	[ "$(value "$1" "$2")" = "$3" ]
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
	[ "$(value "$CHECKED" "$LOCK")" -gt "$1" ] 2> /dev/null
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

echo "== nginx answers"
await answers || { note "no answer from $URL within ${DEADLINE}s"; exit 1; }
MASTER=$(cat "$WORK/logs/nginx.pid")
echo "  master $MASTER"
lint "at start"

echo "== swap.crt as loaded"
await is "$ONDISK" "$SWAP" "$SWAP_OLD" ||
	note "on disk $(value "$ONDISK" "$SWAP"), expected $SWAP_OLD"
is "$LOADED" "$SWAP" "$SWAP_OLD" ||
	note "loaded $(value "$LOADED" "$SWAP"), expected $SWAP_OLD"
is "$PENDING" "$SWAP" 0 || note "a reload is pending for a file nobody touched"
is "$READABLE" "$SWAP" 1 || note "swap.crt is not readable"

echo "== locked.crt: root 0600, the workers may not read it"
await is "$READABLE" "$LOCK" 0 ||
	note "readable stays $(value "$READABLE" "$LOCK") for a file only root may read"
first=$(value "$SUCCESS" "$LOCK")
seen=$(value "$CHECKED" "$LOCK")
await checked_after "$seen" ||
	note "the check of locked.crt did not run again"
echo "  last check $(value "$CHECKED" "$LOCK"), last success $first"
is "$SUCCESS" "$LOCK" "$first" ||
	note "the last success moved to $(value "$SUCCESS" "$LOCK") although no read succeeded"
[ "$(value "$CHECKED" "$LOCK")" -gt "$first" ] 2> /dev/null ||
	note "the last check is not later than the last success"
is "$LOADED" "$LOCK" "$LOCKED" ||
	note "loaded $(value "$LOADED" "$LOCK"), expected $LOCKED"
is "$ONDISK" "$LOCK" "$LOCKED" ||
	note "the master's read is lost: $(value "$ONDISK" "$LOCK"), expected $LOCKED"
is "$PENDING" "$LOCK" 0 || note "a reload is pending for locked.crt"

echo "== a certificate named with variables"
if printf '%s\n' "$BODY" | grep -F 'nginx_cert_expiry_not_inventoried{reason="variables",' |
	grep -F "certificate=\"$WORK/certs/\$ssl_server_name.crt\"" |
	grep -F "config_file=\"$WORK/conf/nginx.conf\"" |
	grep -qF "config_line=\"$VAR_LINE\"} 1"
then
	echo "  listed, with the server block on line $VAR_LINE"
else
	note "not listed as not inventoried, or not with line $VAR_LINE"
	printf '%s\n' "$BODY" | grep not_inventoried | sed 's/^/    /' >&2
fi
printf '%s\n' "$BODY" | grep -q 'ssl_server_name.crt"}' &&
	note "the certificate with variables appears as a watched file"

echo "== a file name that needs escaping"
if is "$LOADED" "$ODD_LABEL" "$ODD"; then
	echo "  escaped, and loaded $ODD"
else
	note "no sample with the escaped label for the odd file name"
	printf '%s\n' "$BODY" | grep -F 'odd' | sed 's/^/    /' >&2
fi

echo "== every worker, before the renewal"
across_workers "before the renewal"

echo "== swap.crt renewed on disk, no reload"
cp "$WORK/certs/swap.next" "$WORK/certs/swap.tmp"
mv "$WORK/certs/swap.tmp" "$SWAP"
await is "$ONDISK" "$SWAP" "$SWAP_NEW" ||
	note "on disk stays $(value "$ONDISK" "$SWAP"), expected $SWAP_NEW"
is "$LOADED" "$SWAP" "$SWAP_OLD" ||
	note "loaded $(value "$LOADED" "$SWAP") moved without a reload, expected $SWAP_OLD"
is "$PENDING" "$SWAP" 1 ||
	note "pending $(value "$PENDING" "$SWAP"), expected 1"
echo "  on disk $(value "$ONDISK" "$SWAP"), loaded $(value "$LOADED" "$SWAP"), pending $(value "$PENDING" "$SWAP")"
lint "with a reload pending"
across_workers "with a reload pending"

echo "== reload"
# the workers that answered the last round are the old generation; once
# they are gone, every answer comes from the new one
generation=$ROUND_PIDS
sudo kill -HUP "$MASTER"
# shellcheck disable=SC2086  # one pid per word
await gone $generation ||
	note "the old generation of workers is still there after ${DEADLINE}s"
await is "$LOADED" "$SWAP" "$SWAP_NEW" ||
	note "loaded $(value "$LOADED" "$SWAP") after the reload, expected $SWAP_NEW"
is "$ONDISK" "$SWAP" "$SWAP_NEW" ||
	note "on disk $(value "$ONDISK" "$SWAP"), expected $SWAP_NEW"
is "$PENDING" "$SWAP" 0 ||
	note "pending $(value "$PENDING" "$SWAP") after the reload, expected 0"
echo "  on disk $(value "$ONDISK" "$SWAP"), loaded $(value "$LOADED" "$SWAP"), pending $(value "$PENDING" "$SWAP")"
await is "$READABLE" "$LOCK" 0 ||
	note "locked.crt reads as readable after the reload"
is "$LOADED" "$LOCK" "$LOCKED" ||
	note "loaded locked.crt $(value "$LOADED" "$LOCK") after the reload, expected $LOCKED"
lint "after the reload"
across_workers "after the reload"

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
