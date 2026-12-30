#!/bin/sh
# Go appends -fno-stack-protector after CGO_CFLAGS. Append our stack protection
# after all compiler arguments so that the final setting enables it.
set -eu
: "${SANDBOXD_CC:?SANDBOXD_CC must name the real C compiler}"
exec "$SANDBOXD_CC" "$@" -fstack-protector-all
