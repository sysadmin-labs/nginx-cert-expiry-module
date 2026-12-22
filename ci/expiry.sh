#!/bin/sh
#
# Hand the module certificates with known end dates and read back what it
# reports.
#
# t/ cannot do this: the report is written when a worker starts and again on
# a timer, it goes to the error log and not into a response, and one of the
# certificates has to be expired already.
#
# Where nginx has stream_ssl, the same three dates are given to stream
# servers as well, $ssl_expiry_days is read from a stream server carrying an
# RSA and an ECDSA certificate, once over each, and a second run without an
# http block shows that the stream block is watched on its own.
#
# usage: ci/expiry.sh <nginx binary>
#
#     EXPIRY_LOAD_MODULE   the objects of a loadable build, space separated
#                          and in load order, as ci/modules.sh prints them
#     EXPIRY_PORT          first of the seven ports used, 18550 by default
#     EXPIRY_WRAP          a command nginx runs under, e.g. valgrind
#     EXPIRY_DEADLINE      seconds any one state may take to appear, 20

set -eu

NGINX=${1:?path to the nginx binary missing}
WORK=${CI_WORK:-$(cd "$(dirname "$0")/.." && pwd)/ci-work}/expiry
PORT=${EXPIRY_PORT:-18550}
DEADLINE=${EXPIRY_DEADLINE:-20}
LOAD=${EXPIRY_LOAD_MODULE:-}

command -v openssl > /dev/null || { echo "openssl(1) is needed" >&2; exit 2; }
command -v curl > /dev/null || { echo "curl(1) is needed" >&2; exit 2; }

STREAM=no
if "$NGINX" -V 2>&1 | grep -q -- '--with-stream_ssl_module'; then
	STREAM=yes
	case " $LOAD " in
	"  ") ;;
	*/ngx_stream_cert_expiry_module.so" "*) ;;
	*)
		echo "ci/expiry.sh: nginx has stream_ssl, but EXPIRY_LOAD_MODULE" \
			"does not load ngx_stream_cert_expiry_module.so" >&2
		exit 2
		;;
	esac
fi

rm -rf "$WORK"
mkdir -p "$WORK/conf" "$WORK/logs" "$WORK/certs" "$WORK/tmp"

fail=0
note() {
	echo "  $1" >&2
	fail=1
}

stamp() {
	# $1 is a signed number of days, "+3" or "-5"; GNU date, then BSD
	date -u -d "$1 days" +%Y%m%d%H%M%SZ 2>/dev/null ||
		date -u -v"$1"d +%Y%m%d%H%M%SZ
}

# Wait until the command holds, at most $DEADLINE seconds.
await() {
	end=$(($(date +%s) + DEADLINE))
	while :; do
		"$@" && return 0
		[ "$(date +%s)" -lt "$end" ] || return 1
		sleep 0.2 2> /dev/null || sleep 1
	done
}

# true when the error log carries the extended regular expression $1
logged() {
	grep -qE "$1" "$WORK/logs/error.log" 2> /dev/null
}

# true when the error log carries more than $2 lines matching $1
more_than() {
	[ "$(grep -cE "$1" "$WORK/logs/error.log" 2> /dev/null || true)" -gt "$2" ]
}

# true when the file $1 has at least $2 lines
lines() {
	[ -f "$1" ] && [ "$(wc -l < "$1" | tr -d ' ')" -ge "$2" ]
}

# An expired certificate cannot be made with "req -x509 -days", which
# counts forward from now, and -not_before/-not_after exist only from
# OpenSSL 3.2 on.  Signing through a local CA with -startdate/-enddate
# works on every version in use.
mkdir -p "$WORK/ca/newcerts"
: > "$WORK/ca/index.txt"
echo 1000 > "$WORK/ca/serial"

cat > "$WORK/ca/openssl.cnf" <<CNF
[ ca ]
default_ca = test_ca

[ test_ca ]
dir             = $WORK/ca
database        = \$dir/index.txt
new_certs_dir   = \$dir/newcerts
serial          = \$dir/serial
certificate     = \$dir/ca.crt
private_key     = \$dir/ca.key
default_md      = sha256
policy          = anything
email_in_dn     = no
rand_serial     = no
unique_subject  = no
preserve        = no

[ anything ]
commonName              = optional
countryName             = optional
stateOrProvinceName     = optional
localityName            = optional
organizationName        = optional
organizationalUnitName  = optional

[ req ]
distinguished_name = dn

[ dn ]
CNF

openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
	-keyout "$WORK/ca/ca.key" -out "$WORK/ca/ca.crt" \
	-subj "/CN=expiry test ca" > /dev/null 2>&1 ||
	{ echo "openssl could not make the test ca" >&2; exit 2; }

make_cert() {
	# $1 name, $2 signed days until it expires, $3 the key, RSA by default
	openssl req -new -newkey "${3:-rsa:2048}" -nodes \
		-keyout "$WORK/certs/$1.key" -out "$WORK/certs/$1.csr" \
		-subj "/CN=$1.test" > /dev/null 2>&1 ||
		{ echo "openssl could not make the $1 request" >&2; exit 2; }

	openssl ca -batch -config "$WORK/ca/openssl.cnf" \
		-startdate "$(stamp -30)" -enddate "$(stamp "$2")" \
		-in "$WORK/certs/$1.csr" -out "$WORK/certs/$1.crt" \
		> /dev/null 2>&1 ||
		{ echo "openssl could not sign the $1 certificate" >&2; exit 2; }
}

openssl ecparam -name prime256v1 -out "$WORK/certs/p256.pem" ||
	{ echo "openssl could not write the curve parameters" >&2; exit 2; }

make_cert soon +3
make_cert later +365
make_cert gone -5

names="soon later gone"
if [ "$STREAM" = yes ]; then
	make_cert s-soon +3
	make_cert s-later +365
	make_cert s-gone -5
	make_cert pair-rsa +40
	make_cert pair-ec +80 "ec:$WORK/certs/p256.pem"
	names="$names s-soon s-later s-gone pair-rsa pair-ec"
fi

for n in $names; do
	printf '  %-8s notAfter %s\n' "$n" \
		"$(openssl x509 -in "$WORK/certs/$n.crt" -noout -enddate | cut -d= -f2)"
done

load=
for so in $LOAD; do
	load="$load
load_module $so;"
done

# one stream server per date, and one with an RSA and an ECDSA certificate
stream_servers() {
	# $1 first port
	p=$1
	for n in s-soon s-later s-gone; do
		cat <<CONF
    server {
        listen 127.0.0.1:$p ssl;
        ssl_certificate     $WORK/certs/$n.crt;
        ssl_certificate_key $WORK/certs/$n.key;
        return "\$ssl_expiry_days\n";
    }
CONF
		p=$((p + 1))
	done
	cat <<CONF
    server {
        listen 127.0.0.1:$p ssl;
        ssl_certificate     $WORK/certs/pair-rsa.crt;
        ssl_certificate_key $WORK/certs/pair-rsa.key;
        ssl_certificate     $WORK/certs/pair-ec.crt;
        ssl_certificate_key $WORK/certs/pair-ec.key;
        access_log $WORK/logs/pair.log days;
        return "\$ssl_expiry_days\n";
    }
CONF
}

stream=
if [ "$STREAM" = yes ]; then
	stream="stream {
    log_format days \"\$ssl_expiry_days\";
    access_log off;

$(stream_servers $((PORT + 3)))
}"
fi

cat > "$WORK/conf/nginx.conf" <<CONF
$load
daemon on;
master_process on;
worker_processes 1;
pid $WORK/logs/nginx.pid;
error_log $WORK/logs/error.log info;
events { worker_connections 64; }
$stream
http {
    access_log off;
    client_body_temp_path $WORK/tmp;

    cert_expiry_warn 14d;
    cert_expiry_check 2s;

    server {
        listen 127.0.0.1:$PORT ssl;
        server_name soon.test;
        ssl_certificate     $WORK/certs/soon.crt;
        ssl_certificate_key $WORK/certs/soon.key;

        location = /days { return 200 "\$ssl_expiry_days\n"; }
    }

    server {
        listen 127.0.0.1:$((PORT + 1)) ssl;
        server_name later.test;
        ssl_certificate     $WORK/certs/later.crt;
        ssl_certificate_key $WORK/certs/later.key;

        location = /days { return 200 "\$ssl_expiry_days\n"; }
    }

    server {
        listen 127.0.0.1:$((PORT + 2)) ssl;
        server_name gone.test;
        ssl_certificate     $WORK/certs/gone.crt;
        ssl_certificate_key $WORK/certs/gone.key;

        location = /days { return 200 "\$ssl_expiry_days\n"; }
    }
}
CONF

MASTER=

running() {
	[ -n "$MASTER" ] && kill -0 "$MASTER" 2> /dev/null
}

stopped() {
	! running
}

started() {
	[ -s "$WORK/logs/nginx.pid" ]
}

start() {
	# $1 the configuration
	rm -f "$WORK/logs/nginx.pid"
	# shellcheck disable=SC2086  # EXPIRY_WRAP is a command line on purpose
	${EXPIRY_WRAP:-} "$NGINX" -p "$WORK" -c "$1" ||
		{ echo "ci/expiry.sh: nginx did not start" >&2; exit 1; }
	await started ||
		{ echo "ci/expiry.sh: no pid file after ${DEADLINE}s" >&2; exit 1; }
	MASTER=$(cat "$WORK/logs/nginx.pid")
}

stop() {
	if running; then
		kill -QUIT "$MASTER" 2> /dev/null || true
		await stopped || note "nginx did not stop within ${DEADLINE}s"
	fi
	MASTER=
}

cleanup() {
	# runs from an EXIT trap under set -e, where a failing line would
	# abort the function and become the exit status of the script
	stop || true
}
trap cleanup EXIT INT TERM

# the days a TLS client is told, $1 the port, $2 the cipher; TLS 1.2, so
# that the cipher picks the certificate.  Bounded where timeout(1) exists,
# a server that never closes would otherwise hold the run.
tls_days() {
	set -- openssl s_client -connect "127.0.0.1:$1" -tls1_2 -cipher "$2" \
		-servername expiry.test -quiet
	if command -v timeout > /dev/null; then
		set -- timeout 10 "$@"
	fi
	"$@" < /dev/null 2> /dev/null | tr -d '\r' | head -1
}

# $1 what, $2 the number, $3 lowest, $4 highest
within() {
	case $2 in
	-[0-9]* | [0-9]*) ;;
	*)
		note "$1: not a number: \"$2\""
		return 0
		;;
	esac
	if [ "$2" -lt "$3" ] || [ "$2" -gt "$4" ]; then
		note "$1: $2, expected $3 to $4"
	fi
}

# The three dates on warn, error and info.  $1 the file stem prefix.
three_dates() {
	echo "== ${1}soon.crt: 3 days left, expect warn"
	await logged "\[warn\].*certificate .*/${1}soon.crt\" expires in [0-9]+ days" ||
		note "no warning for ${1}soon.crt, which expires in three days"

	echo "== ${1}gone.crt: expired, expect error"
	await logged "\[error\].*certificate .*/${1}gone.crt\" expired [0-9]+ days ago" ||
		note "no error line for the expired ${1}gone.crt"

	echo "== ${1}later.crt: 365 days left, expect info only"
	await logged "\[info\].*certificate .*/${1}later.crt\" is good for [0-9]+ more days" ||
		note "${1}later.crt was not mentioned at info level"
	grep -E '\[(warn|error)\]' "$WORK/logs/error.log" | grep -q "/${1}later.crt" &&
		note "the long lived ${1}later.crt was warned about"
	return 0
}

timer_again() {
	# $1 the file the timer has to mention again
	echo "== the timer fires again"
	before=$(grep -c "certificate .*/$1\"" "$WORK/logs/error.log" || true)
	if await more_than "certificate .*/$1\"" "$before"; then
		echo "  $before line(s) for $1 at first, then more"
	else
		note "the timer did not fire again within ${DEADLINE}s"
	fi
}

clean_log() {
	echo "== error log"
	if grep -qE '\[(alert|crit|emerg)\]|exited on signal' "$WORK/logs/error.log"; then
		note "the error log complains"
		grep -E '\[(alert|crit|emerg)\]|exited on signal' "$WORK/logs/error.log" |
			head -3 >&2
	else
		echo "  clean"
	fi
}

start "$WORK/conf/nginx.conf"

echo "== lines written at worker start"
await logged 'certificate ".*/gone.crt"' || true
grep -E 'certificate "' "$WORK/logs/error.log" | sed 's/^.*\] //' | sed 's/^/  /'

three_dates ""

echo '== $ssl_expiry_days over a handshake'
days=$(curl -ks --max-time 5 "https://127.0.0.1:$PORT/days" || true)
echo "  soon.test says $days day(s) left"
within "soon.test" "$days" 2 3

gone=$(curl -ks --max-time 5 "https://127.0.0.1:$((PORT + 2))/days" || true)
echo "  gone.test says $gone day(s) left"
within "gone.test" "$gone" -6 -5

if [ "$STREAM" = yes ]; then
	echo "== the stream servers"
	three_dates s-

	echo '== $ssl_expiry_days of a stream session'
	days=$(tls_days $((PORT + 3)) ECDHE-RSA-AES128-GCM-SHA256 || true)
	echo "  s-soon says $days day(s) left"
	within "s-soon over stream" "$days" 2 3

	gone=$(tls_days $((PORT + 5)) ECDHE-RSA-AES128-GCM-SHA256 || true)
	echo "  s-gone says $gone day(s) left"
	within "s-gone over stream" "$gone" -6 -5

	echo '== $ssl_expiry_days in the stream log, RSA and ECDSA at one server'
	rsa=$(tls_days $((PORT + 6)) ECDHE-RSA-AES128-GCM-SHA256 || true)
	ec=$(tls_days $((PORT + 6)) ECDHE-ECDSA-AES128-GCM-SHA256 || true)
	echo "  told $rsa over RSA, $ec over ECDSA"
	within "RSA handshake" "$rsa" 39 40
	within "ECDSA handshake" "$ec" 79 80
	if await lines "$WORK/logs/pair.log" 2; then
		logged_rsa=$(sed -n 1p "$WORK/logs/pair.log")
		logged_ec=$(sed -n 2p "$WORK/logs/pair.log")
		echo "  logged $logged_rsa, then $logged_ec"
		within "the log line of the RSA session" "$logged_rsa" 39 40
		within "the log line of the ECDSA session" "$logged_ec" 79 80
	else
		note "the stream log did not get two lines within ${DEADLINE}s"
	fi
fi

timer_again soon.crt
[ "$STREAM" = yes ] && timer_again s-soon.crt

clean_log
stop

if [ "$STREAM" = yes ]; then
	echo "== a stream block and no http block"
	mv "$WORK/logs/error.log" "$WORK/logs/error-http.log"
	cat > "$WORK/conf/stream.conf" <<CONF
$load
daemon on;
master_process on;
worker_processes 1;
pid $WORK/logs/nginx.pid;
error_log $WORK/logs/error.log info;
events { worker_connections 64; }
stream {
    cert_expiry_warn 14d;
    cert_expiry_check 1s;
    log_format days "\$ssl_expiry_days";
    access_log off;

$(stream_servers $((PORT + 3)))
}
CONF
	start "$WORK/conf/stream.conf"
	three_dates s-
	timer_again s-soon.crt
	clean_log
	stop
fi

# A loadable build that leaves the stream part out has to say so.
case " $LOAD " in
*/ngx_stream_cert_expiry_module.so" "*)
	echo "== loaded without the stream part"
	without=
	for so in $LOAD; do
		case $so in
		*/ngx_stream_cert_expiry_module.so) ;;
		*) without="$without
load_module $so;" ;;
		esac
	done
	cat > "$WORK/conf/without.conf" <<CONF
$without
error_log $WORK/logs/without.log info;
pid $WORK/logs/without.pid;
events { worker_connections 64; }
stream {
    server {
        listen 127.0.0.1:$((PORT + 3)) ssl;
        ssl_certificate     $WORK/certs/s-soon.crt;
        ssl_certificate_key $WORK/certs/s-soon.key;
        return x;
    }
}
CONF
	out=$("$NGINX" -p "$WORK" -c "$WORK/conf/without.conf" -t 2>&1 || true)
	if printf '%s\n' "$out" |
		grep -q 'ngx_stream_cert_expiry_module is not loaded'
	then
		echo "  said so"
	else
		note "nginx -t did not say that the stream part is missing"
		printf '%s\n' "$out" | sed 's/^/    /' >&2
	fi
	;;
esac

[ "$fail" -eq 0 ] || { echo "ci/expiry.sh: failed" >&2; exit 1; }
echo "ci/expiry.sh: ok"
