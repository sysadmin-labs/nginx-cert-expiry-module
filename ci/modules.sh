#!/bin/sh
#
# Print the loadable objects of an nginx built by ci/build.sh, space
# separated and in the order load_module has to take them:
#
#     ci/modules.sh /tmp/nginx-test
#
# The order matters, an object can only use what is loaded before it:
#
#     ngx_stream_module.so               a stream built as loadable
#     ngx_http_cert_expiry_module.so     the http part and the core both
#                                        parts use
#     ngx_stream_cert_expiry_module.so   the stream part, which needs both
#                                        of the above
#
# Sorting by name would put the stream part before ngx_stream_module.so.
# Prints nothing for a build that has no loadable object.

set -eu

PREFIX=${1:?install prefix missing}

list=
for so in ngx_stream_module.so ngx_http_cert_expiry_module.so \
	ngx_stream_cert_expiry_module.so
do
	if [ -f "$PREFIX/modules/$so" ]; then
		list="$list${list:+ }$PREFIX/modules/$so"
	fi
done

printf '%s\n' "$list"
