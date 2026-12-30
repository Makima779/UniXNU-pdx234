set -euo pipefail
cd "$(dirname "$0")"
for flags in "-O2" "-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all"; do
  exe=$(mktemp /tmp/bb86.XXXXXX)
  trap 'rm -f "$exe"' EXIT
  clang++-21 -std=c++20 -Wall -Wextra -Werror -Wno-unused-function $flags -DMODE_AFTER -I"${1:-$(cd "$(dirname "$0")/../.." && pwd)/drivers/modem}" bb86_host.cpp -o "$exe"
  "$exe" | tail -1
  rm -f "$exe"
done
