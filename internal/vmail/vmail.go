// Package vmail defines the user and group ID that owns the stored mail and
// reads the keys of both Dovecots.
package vmail

// ID is the uid and the gid of the user vmail in images/dovecot. Go code uses
// this constant; the files that cannot (Dockerfiles, docker-compose.yml,
// scripts, the CI) repeat the number, and this package's tests compare them.
//
// A process on the host with the same uid can read a container's files and
// environment through /proc/<pid>/root, so the number must belong to nobody
// there. 60706 to 61183 is the range that systemd lists as unused; no account
// tool of Debian gives it out (useradd stops at 60000), Debian's register of
// fixed IDs has nothing in it, and it is below 65536, where the ranges for user
// namespaces cannot reach it (they start at 100000).
const ID = 61143
