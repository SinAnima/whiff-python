#!/bin/sh
# mise and python-build-standalone ship libpython with an install name of
# `/install/lib/libpython3.x.dylib`. That path does not exist on the machine.
# The test link already records an rpath to the real lib directory, so point
# the load command at `@rpath` before the binary starts.
set -u
bin=$1
shift
if [ -f "$bin" ] && command -v otool >/dev/null 2>&1 && command -v install_name_tool >/dev/null 2>&1; then
    otool -L "$bin" 2>/dev/null | while read -r dep _; do
        case "$dep" in
            /*libpython*.dylib)
                if [ ! -e "$dep" ]; then
                    install_name_tool -change "$dep" "@rpath/$(basename "$dep")" "$bin" || true
                fi
                ;;
        esac
    done
fi
exec "$bin" "$@"
