use Test::Nginx::Socket;

use Time::Local qw(timegm);
use File::Temp qw(tempdir);

# The certificates of stream servers, as cert_expiry_status lists them, and
# the two settings in a stream block.  The suite's own http server answers
# the scrape; the stream block is written through main_config, which
# Test::Nginx 0.32 places in the main context as it is.
#
# Skipped as a whole where nginx has no stream_ssl, since there is no
# stream part then.  A loadable build has to load the stream part as well,
# and leaving it out is a mistake in the run, not a reason to skip.

my $nginx = $ENV{TEST_NGINX_BINARY} || 'nginx';
my $built = `$nginx -V 2>&1`;

if ($built !~ /--with-stream_ssl_module/) {
    plan(skip_all => "$nginx has no stream_ssl");

} elsif (($ENV{TEST_NGINX_LOAD_MODULES} || '') =~ /\S/
         && $ENV{TEST_NGINX_LOAD_MODULES} !~ /ngx_stream_cert_expiry_module/)
{
    die "TEST_NGINX_LOAD_MODULES does not load ngx_stream_cert_expiry_module,"
        . " the stream part of this build\n";

} else {
    plan('no_plan');
}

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

sub enddate {
    my ($file) = @_;

    my $out = `openssl x509 -in '$file' -noout -enddate`;

    $out =~ /notAfter=(\w{3})\s+(\d+)\s+(\d+):(\d+):(\d+)\s+(\d+)/
        or die "no notAfter in $file: $out\n";

    return timegm($5, $4, $3, $2, $month{$1}, $6);
}

make('web', 30);
make('tcp', 40);
make('both', 50);
make('pair-rsa', 70);
make('pair-ec', 80, '-newkey ec -pkeyopt ec_paramgen_curve:P-256');

our %end = map { $_ => enddate("$dir/$_.crt") } qw(web tcp both pair-rsa pair-ec);

$ENV{TEST_NGINX_CERT_DIR} = $dir;
$ENV{TEST_NGINX_RSA_PEM} = do {
    local $/;
    open(my $fh, '<', "$dir/tcp.crt") or die;
    <$fh>;
};

# three stream listeners next to the suite's own port
my $base = $ENV{TEST_NGINX_PORT} || 1984;
$ENV{TEST_NGINX_STREAM_PORT1} ||= $base + 1;
$ENV{TEST_NGINX_STREAM_PORT2} ||= $base + 2;
$ENV{TEST_NGINX_STREAM_PORT3} ||= $base + 3;

our @files = qw(loaded_not_after_timestamp_seconds
                file_not_after_timestamp_seconds file_readable reload_pending
                last_check_timestamp_seconds last_success_timestamp_seconds);

no_shuffle();
run_tests();

__DATA__

=== TEST 1: a stream certificate is listed with context="stream"
--- main_config
    stream {
        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT1 ssl;
            ssl_certificate     $TEST_NGINX_CERT_DIR/tcp.crt;
            ssl_certificate_key $TEST_NGINX_CERT_DIR/tcp.key;
            return ok;
        }
    }
--- config
    ssl_certificate     $TEST_NGINX_CERT_DIR/web.crt;
    ssl_certificate_key $TEST_NGINX_CERT_DIR/web.key;

    location = /metrics {
        cert_expiry_status;
    }
--- request
GET /metrics
--- response_body_like eval
my $d = quotemeta($::dir);
my $l = 'nginx_cert_expiry_loaded_not_after_timestamp_seconds';
my $f = 'nginx_cert_expiry_file_not_after_timestamp_seconds';
qr/(?=.*^$l\{context="http",file="$d\/web\.crt"\} $::end{web}\n)(?=.*^$l\{context="stream",file="$d\/tcp\.crt"\} $::end{tcp}\n)(?=.*^$f\{context="stream",file="$d\/tcp\.crt"\} $::end{tcp}\n)(?=.*^nginx_cert_expiry_reload_pending\{context="stream",file="$d\/tcp\.crt"\} 0\n)(?=.*^nginx_cert_expiry_file_readable\{context="stream",file="$d\/tcp\.crt"\} 1\n)/sm
--- response_body_unlike
context="http",file="[^"]*tcp\.crt"
--- no_error_log
[alert]



=== TEST 2: a file in both blocks has a sample for each in every family
--- main_config
    stream {
        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT1 ssl;
            ssl_certificate     $TEST_NGINX_CERT_DIR/both.crt;
            ssl_certificate_key $TEST_NGINX_CERT_DIR/both.key;
            return ok;
        }
    }
--- config
    ssl_certificate     $TEST_NGINX_CERT_DIR/both.crt;
    ssl_certificate_key $TEST_NGINX_CERT_DIR/both.key;

    location = /metrics {
        cert_expiry_status;
    }
--- request
GET /metrics
--- response_body_like eval
my $d = quotemeta($::dir);
my $re = '';
for my $f (@::files) {
    my $n = "nginx_cert_expiry_$f";
    $re .= "(?=.*^$n\\{context=\"http\",file=\"$d/both\\.crt\"\\} (\\d+)\\n"
         . "$n\\{context=\"stream\",file=\"$d/both\\.crt\"\\} \\g{-1}\\n)";
}
qr/\A(?=.*^nginx_cert_expiry_loaded_not_after_timestamp_seconds\{context="stream",file="$d\/both\.crt"\} $::end{both}\n)$re/sm
--- no_error_log
[alert]



=== TEST 3: an RSA and an ECDSA certificate of one stream server
--- main_config
    stream {
        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT1 ssl;
            ssl_certificate     $TEST_NGINX_CERT_DIR/pair-rsa.crt;
            ssl_certificate_key $TEST_NGINX_CERT_DIR/pair-rsa.key;
            ssl_certificate     $TEST_NGINX_CERT_DIR/pair-ec.crt;
            ssl_certificate_key $TEST_NGINX_CERT_DIR/pair-ec.key;
            return ok;
        }
    }
--- config
    location = /metrics {
        cert_expiry_status;
    }
--- request
GET /metrics
--- response_body_like eval
my $d = quotemeta($::dir);
my $l = 'nginx_cert_expiry_loaded_not_after_timestamp_seconds';
qr/^$l\{context="stream",file="$d\/pair-rsa\.crt"\} $::end{'pair-rsa'}\n$l\{context="stream",file="$d\/pair-ec\.crt"\} $::end{'pair-ec'}\n/m
--- no_error_log
[alert]



=== TEST 4: a stream certificate named with variables is not inventoried
--- main_config
    stream {
        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT1 ssl;
            ssl_certificate     $TEST_NGINX_CERT_DIR/$ssl_server_name.crt;
            ssl_certificate_key $TEST_NGINX_CERT_DIR/tcp.key;
            return ok;
        }
    }
--- config
    location = /metrics {
        cert_expiry_status;
    }
--- request
GET /metrics
--- response_body_like eval
my $d = quotemeta($::dir);
qr/^nginx_cert_expiry_not_inventoried\{context="stream",reason="variables",certificate="$d\/\$ssl_server_name\.crt",config_file="[^"]*nginx\.conf",config_line="[1-9][0-9]*"\} 1\n/m
--- response_body_unlike
ssl_server_name\.crt"\}
--- no_error_log
[alert]



=== TEST 5: an inline stream certificate is listed by its prefix only
--- main_config
    stream {
        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT1 ssl;
            ssl_certificate     "data:$TEST_NGINX_RSA_PEM";
            ssl_certificate_key $TEST_NGINX_CERT_DIR/tcp.key;
            return ok;
        }
    }
--- config
    location = /metrics {
        cert_expiry_status;
    }
--- request
GET /metrics
--- response_body_like eval
qr/^nginx_cert_expiry_not_inventoried\{context="stream",reason="data",certificate="data:",config_file="[^"]*nginx\.conf",config_line="[1-9][0-9]*"\} 1$/m
--- response_body_unlike
BEGIN CERTIFICATE
--- no_error_log
[alert]



=== TEST 6: the stream block can set the interval
--- main_config
    stream {
        cert_expiry_check 45s;
        cert_expiry_warn 3d;

        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT1 ssl;
            ssl_certificate     $TEST_NGINX_CERT_DIR/tcp.crt;
            ssl_certificate_key $TEST_NGINX_CERT_DIR/tcp.key;
            return ok;
        }
    }
--- config
    location = /metrics {
        cert_expiry_status;
    }
--- request
GET /metrics
--- response_body_like eval
qr/^nginx_cert_expiry_check_interval_seconds 45\.000$/m
--- no_error_log
[alert]



=== TEST 7: the same value in both blocks is accepted
--- main_config
    stream {
        cert_expiry_check 2m;
        cert_expiry_warn 10d;

        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT1;
            return ok;
        }
    }
--- http_config
    cert_expiry_check 120s;
    cert_expiry_warn 240h;
--- config
    location = /metrics {
        cert_expiry_status;
    }
--- request
GET /metrics
--- response_body_like eval
qr/^nginx_cert_expiry_check_interval_seconds 120\.000$/m
--- no_error_log
[alert]



=== TEST 8: a different interval in the two blocks is refused
--- main_config
    stream {
        cert_expiry_check 1m;

        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT1;
            return ok;
        }
    }
--- http_config
    cert_expiry_check 2m;
--- config
    location = /t { return 200 ok; }
--- must_die
--- error_log
"cert_expiry_check" differs from the one in the stream block



=== TEST 9: a different threshold in the two blocks is refused
--- http_config
    cert_expiry_warn 14d;
--- main_config
    stream {
        cert_expiry_warn 7d;

        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT1;
            return ok;
        }
    }
--- config
    location = /t { return 200 ok; }
--- must_die
--- error_log
"cert_expiry_warn" differs from the one in the



=== TEST 10: twice in the stream block is a duplicate
--- main_config
    stream {
        cert_expiry_check 1m;
        cert_expiry_check 1m;

        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT1;
            return ok;
        }
    }
--- config
    location = /t { return 200 ok; }
--- must_die
--- error_log
"cert_expiry_check" directive is duplicate



=== TEST 11: under a second is refused in the stream block too
--- main_config
    stream {
        cert_expiry_check 500ms;

        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT1;
            return ok;
        }
    }
--- config
    location = /t { return 200 ok; }
--- must_die
--- error_log
"cert_expiry_check" must be at least 1s



=== TEST 12: a threshold that is not a time is refused in the stream block
--- main_config
    stream {
        cert_expiry_warn fortnight;

        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT1;
            return ok;
        }
    }
--- config
    location = /t { return 200 ok; }
--- must_die
--- error_log
invalid value



=== TEST 13: $ssl_expiry_days is known to the stream block
--- main_config
    stream {
        log_format days "$ssl_expiry_days";

        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT1;
            access_log off;
            return "[$ssl_expiry_days]";
        }
    }
--- config
    location = /t { return 200 ok; }
--- request
GET /t
--- response_body chomp
ok
--- no_error_log
[emerg]



=== TEST 14: several stream servers, each file once
--- main_config
    stream {
        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT1 ssl;
            ssl_certificate     $TEST_NGINX_CERT_DIR/tcp.crt;
            ssl_certificate_key $TEST_NGINX_CERT_DIR/tcp.key;
            return ok;
        }
        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT2 ssl;
            ssl_certificate     $TEST_NGINX_CERT_DIR/tcp.crt;
            ssl_certificate_key $TEST_NGINX_CERT_DIR/tcp.key;
            return ok;
        }
        server {
            listen 127.0.0.1:$TEST_NGINX_STREAM_PORT3 ssl;
            ssl_certificate     $TEST_NGINX_CERT_DIR/web.crt;
            ssl_certificate_key $TEST_NGINX_CERT_DIR/web.key;
            return ok;
        }
    }
--- config
    location = /metrics {
        cert_expiry_status;
    }
--- request
GET /metrics
--- response_body_like eval
my $d = quotemeta($::dir);
my $l = 'nginx_cert_expiry_loaded_not_after_timestamp_seconds';
qr/^# TYPE $l gauge\n$l\{context="stream",file="$d\/tcp\.crt"\} $::end{tcp}\n$l\{context="stream",file="$d\/web\.crt"\} $::end{web}\n# HELP /m
--- no_error_log
[alert]
