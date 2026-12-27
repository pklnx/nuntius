# The own images: one definition for CI (the docker-build job),
# `make images` and the release workflow (#5 plan, "Repository layout").
#
#   docker buildx bake                      # every image, native platform
#   docker buildx bake postfix --load       # one image into the local store
#   PLATFORM=linux/arm64 docker buildx bake unbound
#
# Contexts are relative paths inside the repository; named `contexts` are
# not used (tools/check-image-pins, rule 5).

variable "VERSION" {
  default = "dev"
}

# Registry prefix of the image names.
variable "REGISTRY" {
  default = "ghcr.io/pklnx"
}

# One platform, such as linux/arm64; empty builds for the builder's own.
variable "PLATFORM" {
  default = ""
}

group "default" {
  targets = ["nuntius", "postfix", "unbound", "olefy", "sogo", "dovecot"]
}

target "_common" {
  platforms = PLATFORM == "" ? [] : [PLATFORM]
  args = {
    VERSION = VERSION
  }
  # The licences label is per target (#27 plan, finding 5): Nuntius's
  # licence, the PolyForm Strict License 1.0.0, covers only Nuntius's own
  # files; it has no SPDX identifier, so the labels name it
  # LicenseRef-PolyForm-Strict-1.0.0. The per-package licences of the Debian
  # base and of every other component are in the release's SBOMs.
  # io.github.pklnx.nuntius.sources points to the release's SOURCES.md, the
  # directions to the sources next to the object code (GPLv3 section 6(d),
  # the licence decision 6835095391); a dev build names a URL that does
  # not resolve, which is right for an unreleased build.
  labels = {
    "org.opencontainers.image.source"  = "https://github.com/pklnx/nuntius"
    "org.opencontainers.image.version" = VERSION
    "org.opencontainers.image.vendor"  = "pklnx"
    "io.github.pklnx.nuntius.sources"  = "https://github.com/pklnx/nuntius/releases/download/v${VERSION}/SOURCES.md"
  }
}

target "nuntius" {
  inherits   = ["_common"]
  context    = "."
  dockerfile = "Dockerfile"
  tags       = ["${REGISTRY}/nuntius:${VERSION}"]
  labels = {
    "org.opencontainers.image.title"       = "Nuntius"
    "org.opencontainers.image.description" = "Nuntius service and command-line tool"
    # Nuntius's own binary. BSD-3-Clause: the go-crypt code copied into
    # internal/password (NOTICE). The Go modules it is built from and the
    # distroless base packages are listed with their licences in the SBOM.
    "org.opencontainers.image.licenses" = "LicenseRef-PolyForm-Strict-1.0.0 AND BSD-3-Clause"
  }
}

# Postfix (Debian's package): "dual-licensed under both the Eclipse Public
# License version 2.0 and the IBM Public License version 1.0", as
# /usr/share/doc/postfix/copyright in the built image says (#27 part 4b);
# LicenseRef-PolyForm-Strict-1.0.0 for Nuntius's own scripts.
target "postfix" {
  inherits   = ["_common"]
  context    = "images"
  dockerfile = "postfix/Dockerfile"
  tags       = ["${REGISTRY}/nuntius-postfix:${VERSION}"]
  labels = {
    "org.opencontainers.image.title"       = "Nuntius Postfix"
    "org.opencontainers.image.description" = "Postfix for the Nuntius edge role"
    "org.opencontainers.image.licenses"    = "LicenseRef-PolyForm-Strict-1.0.0 AND (IPL-1.0 OR EPL-2.0)"
  }
}

# Unbound (Debian's package): BSD-3-Clause, NLnet Labs' licence of
# "Files: *" in /usr/share/doc/unbound/copyright in the built image (#27
# part 4b; a few compat files are ISC or other BSD texts, listed there and
# in the SBOM); LicenseRef-PolyForm-Strict-1.0.0 for Nuntius's own scripts.
target "unbound" {
  inherits   = ["_common"]
  context    = "images"
  dockerfile = "unbound/Dockerfile"
  tags       = ["${REGISTRY}/nuntius-unbound:${VERSION}"]
  labels = {
    "org.opencontainers.image.title"       = "Nuntius Unbound"
    "org.opencontainers.image.description" = "Unbound resolver for the Nuntius roles"
    "org.opencontainers.image.licenses"    = "LicenseRef-PolyForm-Strict-1.0.0 AND BSD-3-Clause"
  }
}

# olefy and the two wheels (#44). Nuntius's own nuntius-health and
# nuntius-olevba are LicenseRef-PolyForm-Strict-1.0.0; the licences of olefy and the wheels
# apply to the rest of the image's content (#55), read from the pinned
# wheels' files (#59):
# - olefy at 9c01c571: Apache-2.0 (its LICENSE and olefy.py's header).
# - oletools 0.60.2: BSD-2-Clause (LICENSE.md), which excludes its
#   thirdparty folder and names MIT for the officeparser code in olevba.
#   Its other parts: ezhexviewer's hexdump3 (PSF-2.0, a Python Cookbook
#   recipe), ppt_record_parser's IterStream (a Stack Overflow answer of
#   2013, CC-BY-SA-3.0), and in thirdparty/ prettytable (BSD-3-Clause,
#   COPYING), xglob and tablestream (BSD-2-Clause), xxxswf (GPL-3.0,
#   LICENSE.txt) and oledump (public domain, the files' headers).
# - pcodedmp 1.2.6: GPL-3.0 (its LICENSE and classifier; it grants no "or
#   later", nor does xxxswf).
target "olefy" {
  inherits   = ["_common"]
  context    = "images"
  dockerfile = "olefy/Dockerfile"
  tags       = ["${REGISTRY}/nuntius-olefy:${VERSION}"]
  labels = {
    "org.opencontainers.image.title"       = "Nuntius olefy"
    "org.opencontainers.image.description" = "olefy (oletools for rspamd) for the Nuntius filter role"
    "org.opencontainers.image.licenses"    = "LicenseRef-PolyForm-Strict-1.0.0 AND Apache-2.0 AND BSD-2-Clause AND BSD-3-Clause AND MIT AND PSF-2.0 AND CC-BY-SA-3.0 AND GPL-3.0-only AND LicenseRef-Public-Domain"
  }
}

# SOGo and SOPE built from Alinto's release tags (#25). Their licences
# apply to the image's content; LicenseRef-PolyForm-Strict-1.0.0 covers
# Nuntius's own nuntius-health and nuntius-sogod (#72 review B, N3).
target "sogo" {
  inherits   = ["_common"]
  context    = "images"
  dockerfile = "sogo/Dockerfile"
  tags       = ["${REGISTRY}/nuntius-sogo:${VERSION}"]
  labels = {
    "org.opencontainers.image.title"       = "Nuntius SOGo"
    "org.opencontainers.image.description" = "SOGo groupware for the Nuntius groupware role"
    "org.opencontainers.image.licenses"    = "LicenseRef-PolyForm-Strict-1.0.0 AND GPL-2.0-or-later AND LGPL-2.0-or-later"
  }
}

# Coherent source image (#156): edge and store Dovecot and edge-addresses
# run it (pklnx/nuntius#38), with Pigeonhole's Sieve for the store
# (pklnx/nuntius#162). Their own licences apply to Dovecot, to Pigeonhole
# (LGPL-2.1-only), to rxi/json.lua and to the build
# patches in dovecot/patches/ (they modify Dovecot's files);
# LicenseRef-PolyForm-Strict-1.0.0 to Nuntius's own files (nuntius-health,
# loader.conf, json-adapter.lua and the recipe files).
target "dovecot" {
  inherits   = ["_common"]
  context    = "images"
  dockerfile = "dovecot/Dockerfile"
  tags       = ["${REGISTRY}/nuntius-dovecot:${VERSION}"]
  labels = {
    "org.opencontainers.image.title"       = "Nuntius Dovecot"
    "org.opencontainers.image.description" = "Dovecot and Pigeonhole (Sieve) built from source for the Nuntius edge and store roles"
    "org.opencontainers.image.licenses"    = "LicenseRef-PolyForm-Strict-1.0.0 AND MIT AND LGPL-2.1-only AND BSD-3-Clause AND Unicode-3.0 AND LicenseRef-Public-Domain"
  }
}
