#!/bin/sh
set -eu

range=${1:?Pass the commit range for the public PR}
login=${2:?Pass the public GitHub login}
git log --format='%ae%x09%ce%x09%an%x09%cn' "$range" -- |
  awk -F '\t' -v login="$login" '
    function is_noreply(email, parts) {
      if (email == login "@users.noreply.github.com") return 1
      return split(email, parts, "+") == 2 && parts[1] ~ /^[0-9]+$/ &&
             parts[2] == login "@users.noreply.github.com"
    }
    NF != 4 || !is_noreply($1) || !is_noreply($2) || $3 != login || $4 != login {
      invalid = 1
    }
    END {
      if (NR == 0 || invalid) {
        print "Expected a nonempty PR range with only the public GitHub commit identity" > "/dev/stderr"
        exit 1
      }
      print "Public GitHub identity verified for " NR " commit(s)"
    }
  '
