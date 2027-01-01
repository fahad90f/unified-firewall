#!/bin/sh
# The version, from the one place that holds it: Cargo.toml.
sed -n '/^\[workspace.package\]/,/^\[/ s/^version = "\(.*\)"/\1/p' "$(dirname "$0")/../../Cargo.toml"
