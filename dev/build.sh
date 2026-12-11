#!/bin/sh
# Builds passkeys.min.js and passkeys.min.css. Roundcube serves these instead
# of the sources when they exist (unless devel_mode is on), so rebuild after
# every change to passkeys.js or passkeys.css and commit the result.
#
#   dev/build.sh
#
# Uses the minifiers of a Roundcube checkout with `npm install` done
# (ROUNDCUBE_DIR, default: a sibling folder named roundcubemail): uglify-js for
# the script, like Roundcube's bin/jsshrink.sh, and less with clean-css for the
# stylesheet.
set -eu

cd "$(dirname "$0")/.."
BIN="${ROUNDCUBE_DIR:-../roundcubemail}/node_modules/.bin"

"$BIN/uglifyjs" --compress --mangle -o passkeys.min.js -- passkeys.js
"$BIN/lessc" --clean-css="--s1" passkeys.css passkeys.min.css

wc -c passkeys.js passkeys.min.js passkeys.css passkeys.min.css
