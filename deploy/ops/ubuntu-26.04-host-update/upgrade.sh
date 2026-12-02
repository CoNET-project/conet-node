#!/bin/sh
set -eu
case "$#" in
    0) exec /usr/bin/sudo -n -- /usr/local/libexec/conet-ubuntu-26.04-upgrade ;;
    1) if [ "$1" = "--plan" ]; then
           exec /usr/bin/sudo -n -- /usr/local/libexec/conet-ubuntu-26.04-upgrade --plan
       fi ;;
esac
exit 64
