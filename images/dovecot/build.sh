#!/bin/sh
set -eu
export LC_ALL=C VERSION=2.4.5
export LUA_CFLAGS=-I/usr/include/lua5.4 LUA_LIBS=-llua5.4
export PYTHON=/usr/bin/python3 PERL=/usr/bin/perl WGET=/bin/false RPCGEN=/bin/false
export CFLAGS='-O2 -g' CXXFLAGS='-O2 -g'
umask 022
# These are deliberately literal arguments, not sourced shell or network input.
set --
while IFS= read -r flag; do set -- "$@" "$flag"; done </recipe/configure.args
sh autogen.sh
./configure "$@"
# Explicitly fail on feature fallback; flags alone are not build evidence.
for macro in HAVE_LUA BUILTIN_LUA HAVE_LIBSODIUM HAVE_LZ4 HAVE_ZSTD HAVE_LIBCAP HAVE_LIBICU HAVE_LIBPCRE HAVE_OPENSSL3 IOLOOP_EPOLL IOLOOP_NOTIFY_INOTIFY; do
    grep -q "^#define $macro\\b" config.h
done
grep -q '^#define DOVECOT_ABI_VERSION "2.4.ABIv5-nuntius-foundation-v1"' config.h
make -j2 WGET=/bin/false
# Source-pinned offline codec/encrypted-stream unit checks supplement installed
# module loading. They do not substitute for #100 mail or lifetime acceptance.
make -C src/lib-compression -j2 check WGET=/bin/false
make -C src/lib-dcrypt -j2 check WGET=/bin/false
make -C src/lib-ssl-iostream -j2 check WGET=/bin/false
make install DESTDIR=/out WGET=/bin/false
sh /recipe/build-pigeonhole.sh
cp config.log config.h /evidence/
sha256sum src/lib/unicode-data-tables.c src/lib/unicode-data-tables.h src/lib/unicode-data-types.c src/lib/unicode-data-types.h > /evidence/generated-unicode.sha256
cp /usr/share/nuntius/packages.txt /evidence/build-packages.txt
readelf -W -l src/master/.libs/dovecot > /evidence/master-program-headers.txt
readelf -W -d src/master/.libs/dovecot > /evidence/master-dynamic.txt
readelf -W -h src/master/.libs/dovecot > /evidence/master-elf-header.txt
readelf -W -s src/master/.libs/dovecot > /evidence/master-symbols.txt
grep -q GNU_RELRO /evidence/master-program-headers.txt
grep -q BIND_NOW /evidence/master-dynamic.txt
grep -Eq 'Type:[[:space:]]+DYN' /evidence/master-elf-header.txt
grep -q __stack_chk_fail /evidence/master-symbols.txt
# No active generic config, development tools, or mixed vendor modules.
rm -f /out/etc/dovecot/dovecot.conf
rm -rf /out/usr/include /out/usr/lib/pkgconfig /out/usr/share/aclocal
find /out -type f \( -name '*.a' -o -name '*.la' \) -delete
install -d -m 0755 /out/usr/share/dovecot/nuntius /out/usr/share/doc/nuntius-dovecot
for f in COPYING COPYING.MIT COPYING.LGPL AUTHORS; do
    install -m 0644 "$f" /out/usr/share/doc/nuntius-dovecot/
done
install -m 0644 /src/json/LICENSE /out/usr/share/doc/nuntius-dovecot/JSON-LICENSE
install -m 0644 /src/json/json.lua /out/usr/share/dovecot/nuntius/rxi-json.lua
install -m 0644 /recipe/json-adapter.lua /recipe/check-install /out/usr/share/dovecot/nuntius/
(cd /out && sha256sum usr/share/dovecot/nuntius/rxi-json.lua usr/share/dovecot/nuntius/json-adapter.lua) > /evidence/json.sha256
find /out -printf '%y %m %U %G %p %l\n' | LC_ALL=C sort > /evidence/install-modes-links.txt
cp -R /evidence /out/usr/share/doc/nuntius-dovecot/build
cp /recipe/auxiliary.json /recipe/core-source.sha256 /recipe/json-source.sha256 /recipe/pigeonhole-source.sha256 /recipe/pigeonhole-files.txt /recipe/configure.args /out/usr/share/doc/nuntius-dovecot/build/
cp -R /recipe/patches /out/usr/share/doc/nuntius-dovecot/build/
# Keep debug symbols: no separate unaccounted binary artifact. Record every
# installed program/module's bytes and resolve every ELF in the final stage.
find /out/usr/bin /out/usr/sbin /out/usr/libexec /out/usr/lib/dovecot -type f -print |
    LC_ALL=C sort | sed 's|^/out||' > /evidence/native-files.txt
while IFS= read -r f; do
    sha256sum "/out$f" | sed 's|  /out/|  /|'
done </evidence/native-files.txt > /out/usr/share/doc/nuntius-dovecot/build/native.sha256
cp /evidence/native-files.txt /out/usr/share/doc/nuntius-dovecot/build/
