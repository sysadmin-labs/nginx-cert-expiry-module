use Test::Nginx::Socket 'no_plan';

use File::Copy qw(copy);
use File::Temp qw(tempdir);
use Time::Local qw(timegm);

# Certificates made for this run, since a committed one would run out.  A
# server carrying an ssl_certificate loads it whether or not it listens
# with TLS, so the suite's own plain server is enough to carry them.

our $dir = tempdir(CLEANUP => 1);

sub make {
    my ($name, $days, $key) = @_;

    $key ||= '-newkey rsa:2048';

    system("openssl req -x509 $key -nodes -days $days"
           . " -keyout '$dir/$name.key' -out '$dir/$name.crt'"
           . " -subj /CN=$name.test 2>/dev/null") == 0
        or die "openssl could not make $name\n";
}

my %month = (Jan => 0, Feb => 1, Mar => 2, Apr => 3, May => 4, Jun => 5,
             Jul => 6, Aug => 7, Sep => 8, Oct => 9, Nov => 10, Dec => 11);

# notAfter as a Unix time, out of what openssl prints; every openssl in
# use prints "Jan  2 03:04:05 2027 GMT"
sub enddate {
    my ($file) = @_;

    my $out = `openssl x509 -in '$file' -noout -enddate`;

    $out =~ /notAfter=(\w{3})\s+(\d+)\s+(\d+):(\d+):(\d+)\s+(\d+)/
        or die "no notAfter in $file: $out\n";

    return timegm($5, $4, $3, $2, $month{$1}, $6);
}

make('rsa', 30);
make('ec', 60, '-newkey ec -pkeyopt ec_paramgen_curve:P-256');

our $rsa = enddate("$dir/rsa.crt");
our $ec = enddate("$dir/ec.crt");

# a double quote, a backslash, a line feed and a byte that is not UTF-8
our $odd = "odd\"b\\c\nd\xff.crt";
copy("$dir/rsa.crt", "$dir/$odd") or die "cannot copy to the odd name\n";

(my $quoted = $dir) =~ s/([\\"])/\\$1/g;

$ENV{TEST_NGINX_CERT_DIR} = $dir;
$ENV{TEST_NGINX_ODD_CERT} = "\"$quoted/odd\\\"b\\\\c\\nd\xff.crt\"";
$ENV{TEST_NGINX_RSA_PEM} = do {
    local $/;
    open(my $fh, '<', "$dir/rsa.crt") or die;
    <$fh>;
};

our $odd_label = "$quoted/odd\\\"b\\\\c\\nd\xef\xbf\xbd.crt";

our $loaded = 'nginx_cert_expiry_loaded_not_after_timestamp_seconds';
our $ondisk = 'nginx_cert_expiry_file_not_after_timestamp_seconds';

run_tests();

__DATA__

=== TEST 1: each file of an RSA and ECDSA pair with the date nginx loaded
--- config
    ssl_certificate     $TEST_NGINX_CERT_DIR/rsa.crt;
    ssl_certificate_key $TEST_NGINX_CERT_DIR/rsa.key;
    ssl_certificate     $TEST_NGINX_CERT_DIR/ec.crt;
    ssl_certificate_key $TEST_NGINX_CERT_DIR/ec.key;

    location = /metrics {
        cert_expiry_status;
    }
--- request
GET /metrics
--- response_headers
Content-Type: text/plain; version=0.0.4
--- response_body_like eval
my $d = quotemeta($::dir);
qr/^\Q$::loaded\E\{context="http",file="$d\/rsa\.crt"\} $::rsa\n\Q$::loaded\E\{context="http",file="$d\/ec\.crt"\} $::ec\n.*^\Q$::ondisk\E\{context="http",file="$d\/rsa\.crt"\} $::rsa\n\Q$::ondisk\E\{context="http",file="$d\/ec\.crt"\} $::ec\n.*^nginx_cert_expiry_file_readable\{context="http",file="$d\/rsa\.crt"\} 1\n.*^nginx_cert_expiry_reload_pending\{context="http",file="$d\/rsa\.crt"\} 0\nnginx_cert_expiry_reload_pending\{context="http",file="$d\/ec\.crt"\} 0\n.*^nginx_cert_expiry_last_success_timestamp_seconds\{context="http",file="$d\/ec\.crt"\} \d+\n/sm
--- no_error_log
[alert]



=== TEST 2: every family is announced, and the interval is in seconds
--- http_config
    cert_expiry_check 90s;
--- config
    ssl_certificate     $TEST_NGINX_CERT_DIR/rsa.crt;
    ssl_certificate_key $TEST_NGINX_CERT_DIR/rsa.key;

    location = /metrics {
        cert_expiry_status;
    }
--- request
GET /metrics
--- response_body_like eval
my $re = '';
for my $f (qw(loaded_not_after_timestamp_seconds
              file_not_after_timestamp_seconds file_readable reload_pending
              last_check_timestamp_seconds last_success_timestamp_seconds
              check_interval_seconds not_inventoried))
{
    $re .= "^# HELP nginx_cert_expiry_$f .+\\n# TYPE nginx_cert_expiry_$f gauge\\n.*";
}
qr/\A(?=.*^nginx_cert_expiry_check_interval_seconds 90\.000\n)$re/sm
--- no_error_log
[alert]



=== TEST 3: POST is refused, and the answer says what is allowed
--- config
    ssl_certificate     $TEST_NGINX_CERT_DIR/rsa.crt;
    ssl_certificate_key $TEST_NGINX_CERT_DIR/rsa.key;

    location = /metrics {
        cert_expiry_status;
    }
--- request
POST /metrics
x=1
--- error_code: 405
--- response_headers
Allow: GET, HEAD
--- response_body_unlike
nginx_cert_expiry
--- no_error_log
[alert]



=== TEST 4: HEAD gets the headers and no body
--- config
    ssl_certificate     $TEST_NGINX_CERT_DIR/rsa.crt;
    ssl_certificate_key $TEST_NGINX_CERT_DIR/rsa.key;

    location = /metrics {
        cert_expiry_status;
    }
--- request
HEAD /metrics
--- error_code: 200
--- response_headers
Content-Type: text/plain; version=0.0.4
--- response_headers_like
Content-Length: [1-9][0-9]*
--- response_body
--- no_error_log
[alert]



=== TEST 5: without the directive nothing answers with the inventory
--- config
    ssl_certificate     $TEST_NGINX_CERT_DIR/rsa.crt;
    ssl_certificate_key $TEST_NGINX_CERT_DIR/rsa.key;

    location = /metrics {
        return 404;
    }
--- request
GET /metrics
--- error_code: 404
--- response_body_unlike
nginx_cert_expiry



=== TEST 6: a certificate named with variables is listed as not inventoried
--- http_config
    server {
        listen       $TEST_NGINX_SERVER_PORT;
        server_name  variables.test;
        ssl_certificate     $TEST_NGINX_CERT_DIR/$ssl_server_name.crt;
        ssl_certificate_key $TEST_NGINX_CERT_DIR/rsa.key;
    }
--- config
    location = /metrics {
        cert_expiry_status;
    }
--- request
GET /metrics
--- response_body_like eval
my $d = quotemeta($::dir);
qr/^nginx_cert_expiry_not_inventoried\{context="http",reason="variables",certificate="$d\/\$ssl_server_name\.crt",config_file="[^"]*nginx\.conf",config_line="[1-9][0-9]*"\} 1\n/m
--- response_body_unlike
ssl_server_name\.crt"\}
--- no_error_log
[alert]



=== TEST 7: an inline certificate is listed by its prefix only
--- config
    ssl_certificate     "data:$TEST_NGINX_RSA_PEM";
    ssl_certificate_key $TEST_NGINX_CERT_DIR/rsa.key;

    location = /metrics {
        cert_expiry_status;
    }
--- request
GET /metrics
--- response_body_like eval
qr/^nginx_cert_expiry_not_inventoried\{context="http",reason="data",certificate="data:",config_file="[^"]*nginx\.conf",config_line="[1-9][0-9]*"\} 1$/m
--- response_body_unlike
BEGIN CERTIFICATE
--- no_error_log
[alert]



=== TEST 8: a file name with a quote, a backslash, a line feed and a stray byte
--- config
    ssl_certificate     $TEST_NGINX_ODD_CERT;
    ssl_certificate_key $TEST_NGINX_CERT_DIR/rsa.key;

    location = /metrics {
        cert_expiry_status;
    }
--- request
GET /metrics
--- response_body_like eval
qr/^\Q$::loaded\E\{context="http",file="\Q$::odd_label\E"\} $::rsa\n/m
--- no_error_log
[alert]



=== TEST 9: no certificate at all still makes a well formed answer
--- config
    location = /metrics {
        cert_expiry_status;
    }
--- request
GET /metrics
--- response_body_like eval
qr/\A# HELP nginx_cert_expiry_loaded_not_after_timestamp_seconds /
--- response_body_unlike
\{context=
--- no_error_log
[alert]



=== TEST 10: the directive takes no argument
--- config
    location = /metrics {
        cert_expiry_status on;
    }
--- must_die
--- error_log
invalid number of arguments
