#!/bin/sh
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec pkexec install -o root -g root -m 0755 -- "$HERE/linspectacles-problem-finder-helper" /usr/libexec/linspectacles-problem-finder-helper
