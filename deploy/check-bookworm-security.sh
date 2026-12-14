#!/bin/sh
# Check Debian package revisions, including backported security fixes.
set -eu

require_version() {
    installed=$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$1")
    if [ "${installed%% *}" != installed ] || ! dpkg --compare-versions "${installed#* }" ge "$2"; then
        printf '%s requires Debian version %s or newer (found %s)\n' "$1" "$2" "$installed" >&2
        exit 1
    fi
}

require_version libbrotli1 1.0.9-2+deb12u1             # DLA-4855-1
require_version libexpat1 2.5.0-1+deb12u5              # DLA-4849-1
require_version libssl3 3.0.22-1~deb12u2               # DLA-4859-1
require_version openssl 3.0.22-1~deb12u2
require_version apt 2.6.2                              # DLA-4880-1
require_version libapt-pkg6.0 2.6.2
require_version ca-certificates 20250419~deb12u2       # DLA-4845-1
require_version libsasl2-2 2.1.28+dfsg-10+deb12u1      # DLA-4871-1
require_version libsasl2-modules-db 2.1.28+dfsg-10+deb12u1
require_version libc6 2.36-9+deb12u15                 # DLA-4975-1
require_version libc-bin 2.36-9+deb12u15
require_version libzstd1 1.5.4+dfsg2-5+deb12u1        # DLA-4946-1
require_version zlib1g 1:1.2.13.dfsg-1+deb12u1        # DLA-4951-1

# DLA-4976-1. Debian assigns a separate epoch to bsdutils.
require_version bsdutils 1:2.38.1-5+deb12u4
for package in libblkid1 libmount1 libsmartcols1 libuuid1 mount util-linux util-linux-extra; do
    require_version "$package" 2.38.1-5+deb12u4
done
