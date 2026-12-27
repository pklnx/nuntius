#!/bin/sh
# Pigeonhole (Sieve) for the store, pklnx/nuntius#162: built against the patched
# core in /src/core, so it has the same ABI name. build.sh runs this after the
# core is in /out: libtool links the modules again there. Without ManageSieve
# and LDAP.
set -eu
cd /src/pigeonhole
find /out \( -type f -o -type l \) | LC_ALL=C sort >/tmp/core-files
# Without this file the build asks Git, which is not here.
cat >pigeonhole-version.h <<'EOF'
#ifndef PIGEONHOLE_VERSION_H
#define PIGEONHOLE_VERSION_H

#define PIGEONHOLE_VERSION_FULL PIGEONHOLE_VERSION " (742bb89)"

#endif /* PIGEONHOLE_VERSION_H */
EOF
sh autogen.sh
./configure --prefix=/usr --exec-prefix=/usr --bindir=/usr/bin --sbindir=/usr/sbin \
    --libdir=/usr/lib --libexecdir=/usr/libexec --sysconfdir=/etc --localstatedir=/var \
    --enable-shared --disable-static --disable-maintainer-mode \
    --with-dovecot=/src/core --with-managesieve=no --with-ldap=no --with-docs=no
make -j2 WGET=/bin/false
make install DESTDIR=/out WGET=/bin/false
find /out \( -type f -o -type l \) | LC_ALL=C sort >/tmp/all-files
LC_ALL=C comm -13 /tmp/core-files /tmp/all-files | sed 's|^/out||' >/evidence/pigeonhole-installed.txt
# Only the files of the list stay. The others could manage scripts, run a script
# over a mailbox or from IMAP, or start programs (sieve_extprograms). The
# managesieve library is a parser that the settings library needs, no service.
LC_ALL=C comm -23 /evidence/pigeonhole-installed.txt /recipe/pigeonhole-files.txt | sed 's|^|/out|' | xargs -r rm --
rmdir /out/usr/lib/dovecot/sieve
while IFS= read -r f; do test -e "/out$f"; done </recipe/pigeonhole-files.txt
grep -aq '2.4.ABIv5-nuntius-foundation-v1' /out/usr/lib/dovecot/lib90_sieve_plugin.so
readelf -W -l /out/usr/lib/dovecot/libdovecot-sieve.so | grep -q GNU_RELRO
install -d -m 0755 /out/usr/share/doc/nuntius-dovecot/pigeonhole
install -m 0644 COPYING COPYING.LGPL AUTHORS /out/usr/share/doc/nuntius-dovecot/pigeonhole/
