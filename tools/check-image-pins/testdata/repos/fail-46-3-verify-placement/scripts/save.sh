#!/bin/sh
# Saves the image the job built, by tag.
docker save ghcr.io/pklnx/nuntius-postfix:dev -o image.tar
