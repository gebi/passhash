#!/bin/sh
# Prints the licenses of everything compiled into the binary.
set -eu

print() {
	printf '==== %s\n\n' "$1"
	cat "$2/LICENSE"
	printf '\n'
}

echo "passhash contains the following third-party software."
echo
print "Go standard library ($(go env GOVERSION))" "$(go env GOROOT)"

mods=$(go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' . | sort -u)
echo "$mods" | while read -r path version dir; do
	print "$path $version" "$dir"
done
