#!/bin/sh
# place-files.sh <from> <to> <record> [<known>]
#
# Brings shipped policies or signatures up to date without taking anything away
# from the operator. Both installers use it.
#
# A file that is as it was shipped is replaced. One that the operator has changed
# stays exactly as it is, and the new version is put next to it as <name>.new.
#
#   <record>  what the last installation placed; written anew
#   <known>   checksums of files shipped before there was such a record
set -eu
from=$1; to=$2; record=$3; known=${4:-/dev/null}
sum() { s=$(sha256sum < "$1"); echo "${s%% *}"; }

install -d -m 0755 "$to"
: > "$record.tmp"
( cd "$from" && find . -type f ) | sort | while read -r f; do
    f=${f#./}
    new=$(sum "$from/$f")
    echo "$new  $to/$f" >> "$record.tmp"
    if [ -f "$to/$f" ]; then
        have=$(sum "$to/$f")
        if [ "$have" != "$new" ] && ! cat "$record" "$known" 2>/dev/null | grep -q "^$have "; then
            install -m 0644 "$from/$f" "$to/$f.new"
            echo "    $to/$f has your changes and stays as it is"
            echo "        the new version is next to it: ${f##*/}.new"
            continue
        fi
    fi
    install -D -m 0644 "$from/$f" "$to/$f"
    rm -f "$to/$f.new"
done
mv "$record.tmp" "$record"
