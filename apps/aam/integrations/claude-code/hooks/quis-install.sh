#!/bin/sh
# Quis ut Deus — downloads the quis release this plugin pins (quis-release.json) and installs it
# as ${CLAUDE_PLUGIN_DATA}/bin/quis, where the hooks and the mod look for it. /quis:setup runs it
# only when the user agreed, through Claude Code's own permission prompt: to install a missing
# quis, or to update the one it downloaded when the plugin pins another release (an update, or a
# recall of a bad release).
#
#   quis-install.sh            download, check and install; an existing quis is left alone
#   quis-install.sh --update   replace the quis this script installed, if it is unchanged since
#   quis-install.sh --force    replace ${CLAUDE_PLUGIN_DATA}/bin/quis whatever it is (a regular file)
#   quis-install.sh --plan     say what it would download, from where and to where (no network);
#                              with --update, say what it would replace, or why it would not
#
# Each install records the binary's SHA-256 in ${CLAUDE_PLUGIN_DATA}/bin/quis.sha256. --update
# replaces bin/quis only while its SHA-256 still equals that record: a quis the user changed or
# put there is left alone, and a quis installed any other way (its own installer, cargo, PATH) is never
# looked at.
#
# The pinned SHA-256 is the guard: the archive is checked against it before anything is read
# from it. Then only `quis` is extracted (an archive with links, devices or paths outside its one
# folder is refused), its `--version` must name the pinned version, and it is moved into place in
# one rename. Everything happens inside ${CLAUDE_PLUGIN_DATA}; nothing runs with sudo. HTTPS only,
# also across redirects, and at most 64 MiB. QUIS_INSTALL_BASE_URL (for the tests: https on
# localhost or 127.0.0.1 only) fetches the same archive from a local server; it changes where,
# never what: the pin still decides.
#
# Needs only uname (and sysctl, to see Rosetta on a Mac), curl, tar, and shasum or sha256sum.

set -u
umask 022

MAX_BYTES=67108864

fail() {
  printf 'quis-install: %s\n' "$*" >&2
  exit 1
}

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd) || fail "cannot find the plugin's folder"
pin_file="$here/../quis-release.json"

mode=install
force=0
update=0
for arg in "$@"; do
  case $arg in
    --plan) mode=plan ;;
    --force) force=1 ;;
    --update) update=1 ;;
    *) fail "unknown argument: $arg" ;;
  esac
done
[ "$force$update" != 11 ] || fail "--force and --update do not go together"

# ---- the pin -------------------------------------------------------------------------------------
# quis-release.json is written by the release process in one layout (two-space JSON); this reads
# exactly that layout and refuses anything else.

[ -f "$pin_file" ] || fail "the plugin has no quis-release.json"
bad_pin="quis-release.json is not in the layout the release process writes, so nothing was downloaded"

# One "key": "value" line at the given indent; empty unless there is exactly one.
pin_value() {
  value=$(sed -n "s/^$1\"$2\": \"\\([^\"]*\\)\",\\{0,1\\}\$/\\1/p" "${3:-$pin_file}")
  case $value in *'
'*) value="" ;; esac
  printf '%s' "$value"
}

# One line, all of it matching the pattern.
matches() {
  case $1 in *'
'*) return 1 ;; esac
  printf '%s\n' "$1" | grep -Eqx "$2"
}

version=$(pin_value '  ' version)
if [ -z "$version" ]; then
  if grep -qx '  "version": null,' "$pin_file"; then
    fail "this plugin pins no quis release yet (quis-release.json has version null), so there is nothing to download. Get it with the one line at https://github.com/KenanKStipek/quis, or build it from source: cargo install --locked --path apps/aam/quis"
  fi
  fail "$bad_pin"
fi
matches "$version" '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?' || fail "$bad_pin"
repository=$(pin_value '  ' repository)
matches "$repository" '[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9._-]{1,100}' || fail "$bad_pin"
case $repository in */. | */.. | *.git) fail "$bad_pin" ;; esac

# ---- the platform --------------------------------------------------------------------------------

os=$(uname -s 2>/dev/null) || os=unknown
arch=$(uname -m 2>/dev/null) || arch=unknown
unsupported="no quis release for $os $arch: releases are built for macOS and Linux on arm64 and x86_64. Build quis from source instead: cargo install --locked --path apps/aam/quis"
case $os in
  Darwin)
    case $arch in
      arm64 | aarch64) target=aarch64-apple-darwin ;;
      x86_64)
        # An x86_64 shell under Rosetta on Apple silicon: the native build is the one to use.
        if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" = 1 ]; then
          target=aarch64-apple-darwin
        else
          target=x86_64-apple-darwin
        fi
        ;;
      *) fail "$unsupported" ;;
    esac
    ;;
  Linux)
    case $arch in
      aarch64 | arm64) target=aarch64-unknown-linux-musl ;;
      x86_64 | amd64) target=x86_64-unknown-linux-musl ;;
      *) fail "$unsupported" ;;
    esac
    ;;
  *) fail "$unsupported" ;;
esac

platform=$(sed -n "/^    \"$target\": {\$/,/^    }/p" "$pin_file")
[ -n "$platform" ] || fail "$bad_pin"
archive=$(printf '%s\n' "$platform" | sed -n 's/^      "archive": "\([^"]*\)",$/\1/p')
digest=$(printf '%s\n' "$platform" | sed -n 's/^      "sha256": "\([0-9a-f]*\)"$/\1/p')
prefix="quis-v$version-$target"
[ "$archive" = "$prefix.tar.gz" ] || fail "$bad_pin"
matches "$digest" '[0-9a-f]{64}' || fail "$bad_pin"

base="https://github.com/$repository/releases/download/v$version"
if [ -n "${QUIS_INSTALL_BASE_URL:-}" ]; then
  # For the tests only: a server on this machine, over https. The pin still decides the digest.
  bad_base="QUIS_INSTALL_BASE_URL is for tests only and must be https://localhost:<port>/... or https://127.0.0.1:<port>/..., with no . or .. segment"
  matches "$QUIS_INSTALL_BASE_URL" 'https://(localhost|127\.0\.0\.1):[0-9]{1,5}(/[A-Za-z0-9._~/-]*)?' || fail "$bad_base"
  case $QUIS_INSTALL_BASE_URL/ in */./* | */../*) fail "$bad_base" ;; esac
  base=${QUIS_INSTALL_BASE_URL%/}
fi
url="$base/$archive"

# ---- where it goes -------------------------------------------------------------------------------

data=${CLAUDE_PLUGIN_DATA:-}
if [ -z "$data" ]; then
  data=$(/bin/sh "$here/quis-hook.sh" --data-dir 2>/dev/null) || data=""
fi
case $data in
  /*) ;;
  *) fail "CLAUDE_PLUGIN_DATA is not set to an absolute path, so there is nowhere to install quis: run this from /quis:setup" ;;
esac
case $data in */../* | */.. | */./* | */.) fail "CLAUDE_PLUGIN_DATA must not contain . or .. ($data)" ;; esac
dest="$data/bin/quis"
record="$data/bin/quis.sha256"

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum <"$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 <"$1" | cut -d' ' -f1; }
else
  fail "neither sha256sum nor shasum is installed, so the download cannot be checked"
fi

# --update: only the file this script installed, unchanged since (its SHA-256 equals the record).
recorded_quis() {
  [ -f "$record" ] && [ ! -L "$record" ] && sed -n 's/^\([0-9a-f]\{64\}\)  quis$/\1/p' "$record" | head -n 1
}
downloaded_and_unchanged() {
  [ -f "$dest" ] && [ ! -L "$dest" ] && recorded=$(recorded_quis) && [ -n "$recorded" ] &&
    [ "$(sha256 "$dest")" = "$recorded" ]
}
if [ "$update" = 1 ]; then
  [ -e "$dest" ] || [ -L "$dest" ] ||
    fail "there is no quis downloaded by this plugin ($dest), so there is nothing to update; a quis installed another way (its own installer, cargo) is updated the way it was installed"
  downloaded_and_unchanged ||
    fail "$dest was not installed by this plugin's download, or was changed since, so it is left alone; update it the way it was installed, or remove it and run /quis:setup again"
  installed=$("$dest" --version 2>/dev/null | head -n 1)
  if [ "$installed" = "quis $version" ]; then
    # Nothing to do; the plan says nothing either, so /quis:setup offers nothing.
    [ "$mode" = plan ] || printf 'quis-install: %s is already quis %s; nothing to do\n' "$dest" "$version"
    exit 0
  fi
  matches "$installed" 'quis [0-9A-Za-z.+-]+' || installed="an unknown version"
fi

if [ "$mode" = plan ]; then
  if [ "$update" = 1 ]; then
    printf 'quis-install: would update %s to quis %s for %s (the release this plugin pins)\n' "$installed" "$version" "$target"
  else
    printf 'quis-install: would download quis %s for %s\n' "$version" "$target"
  fi
  printf '  from    %s\n' "$url"
  printf '  check   SHA-256 %s (pinned by this plugin)\n' "$digest"
  printf '  install %s\n' "$dest"
  exit 0
fi

# Only a regular file is ever replaced: a link or a folder at bin/quis would take the binary out of
# the data folder, or somewhere the hooks never look. Not even --force replaces one.
not_a_file() {
  [ -L "$dest" ] || [ -d "$dest" ]
}
not_a_file && fail "$dest is a symbolic link or a folder; refusing to replace a link or a folder, even with --force"
if [ -e "$dest" ]; then
  [ "$force$update" != 00 ] || fail "$dest already exists and was left alone; run with --force to replace it"
fi
command -v curl >/dev/null 2>&1 || fail "curl is not installed"
command -v tar >/dev/null 2>&1 || fail "tar is not installed"

mkdir -p "$data" || fail "cannot create $data"
[ ! -L "$data/bin" ] || fail "$data/bin is a symbolic link; refusing to install through it"
mkdir -p "$data/bin" || fail "cannot create $data/bin"

# Staging left by an install that was killed outright (a trapped signal cleans up after itself).
for old in "$data"/.quis-install.*; do
  [ -d "$old" ] && [ ! -L "$old" ] || continue
  [ -n "$(find "$old" -prune -mmin +20 2>/dev/null)" ] && rm -rf "$old"
done

stage=$(mktemp -d "$data/.quis-install.XXXXXX") || fail "cannot create a staging folder in $data"
curl_pid=""
cleanup() {
  if [ -n "$curl_pid" ]; then
    kill "$curl_pid" 2>/dev/null
    wait "$curl_pid" 2>/dev/null
  fi
  rm -rf "$stage"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# ---- download and check, before anything is read from the archive --------------------------------

# The size limit has three layers: curl's --max-filesize (which curl before 8.4 ignores when the
# server sends no length), the kernel's file-size limit on curl's own process (ulimit -f), and the
# byte count afterwards. ulimit -f counts 512-byte blocks in dash and busybox but 1024-byte ones in
# bash 3.2, so the unit is measured: one block's worth of a 1024-byte write lands. With SIGXFSZ
# ignored, a write past the limit fails (curl exits 23) instead of killing the process.
unit=$( { (trap '' XFSZ; ulimit -f 1 && exec dd if=/dev/zero of="$stage/unit" bs=1024 count=1); } 2>/dev/null
  wc -c <"$stage/unit" 2>/dev/null | tr -d ' ')
rm -f "$stage/unit"
case $unit in
  512 | 1024) blocks=$((MAX_BYTES / unit + 1)) ;;
  *) fail "cannot limit the size of the download (ulimit -f)" ;;
esac
# -q: never read a ~/.curlrc. curl runs in the background so a signal reaches the traps at once.
(
  trap '' XFSZ
  ulimit -f "$blocks" || exit 125
  exec curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --silent --show-error --location \
    --max-redirs 5 --max-filesize "$MAX_BYTES" --connect-timeout 20 --max-time 900 \
    --output "$stage/$archive" --url "$url"
) &
curl_pid=$!
wait "$curl_pid"
status=$?
curl_pid=""
size=0
[ -f "$stage/$archive" ] && size=$(wc -c <"$stage/$archive" | tr -d ' ')
[ "$status" != 63 ] ||
  fail "the download is larger than the size limit (64 MiB): curl refused it; nothing was installed"
if [ "$status" != 0 ] && [ "$size" -gt "$MAX_BYTES" ]; then
  fail "the download reached the size limit (64 MiB) and was cut off; nothing was installed"
fi
[ "$status" = 0 ] || fail "the download from $url failed (curl exit $status); nothing was installed"
[ "$size" -le "$MAX_BYTES" ] ||
  fail "the downloaded file is larger than the size limit (64 MiB); nothing was installed"

actual=$(sha256 "$stage/$archive")
[ "$actual" = "$digest" ] ||
  fail "the download does not match the SHA-256 this plugin pins for quis $version ($target): expected $digest, got $actual. Nothing was extracted or installed"

# ---- extract only quis ---------------------------------------------------------------------------

tar -tzf "$stage/$archive" >"$stage/names" 2>/dev/null || fail "the archive cannot be read"
tar -tvzf "$stage/$archive" >"$stage/long" 2>/dev/null || fail "the archive cannot be read"
found=0
while IFS= read -r name; do
  # Canonical names only: tar would extract <prefix>/./quis or <prefix>//quis as <prefix>/quis, so an
  # empty, . or .. path component (one trailing / of a folder aside) is refused outright.
  case /${name%/}/ in
    *//* | */./* | */../*) fail "the archive has an entry with an empty, . or .. path component ($name); refusing it" ;;
  esac
  case $name in
    "$prefix/" | "$prefix"/*) ;;
    *) fail "the archive has an entry outside its folder ($name); refusing it" ;;
  esac
  case $name in
    "$prefix/quis") found=$((found + 1)) ;;
    "$prefix/quis/"*) fail "the archive has an unexpected entry ($name); refusing it" ;;
  esac
done <"$stage/names"
# Regular files and folders only: no symbolic or hard links, devices or fifos.
while IFS= read -r line; do
  case $line in
    -*' link to '* | -*' -> '*) fail "the archive has a link entry; refusing it" ;;
    -* | d*) ;;
    *) fail "the archive has an entry that is not a file or folder (a link or device); refusing it" ;;
  esac
done <"$stage/long"
[ "$found" = 1 ] || fail "the archive does not hold exactly one $prefix/quis; refusing it"

mkdir "$stage/x" || fail "cannot create a folder in $stage"
(cd "$stage/x" && tar -xzf "../$archive" "$prefix/quis") || fail "cannot extract quis from the archive"
binary="$stage/x/$prefix/quis"
[ -f "$binary" ] && [ ! -L "$binary" ] || fail "the extracted quis is not a regular file"
chmod 755 "$binary" || fail "cannot make quis executable"

reported=$("$binary" --version 2>/dev/null | head -n 1)
[ "$reported" = "quis $version" ] ||
  fail "the downloaded quis reports \"$reported\", not quis $version, so it was not installed"

# ---- install in one rename, then record what was installed ---------------------------------------

new_sha=$(sha256 "$binary")
[ ! -L "$record" ] && [ ! -d "$record" ] || fail "$record is a symbolic link or a folder; refusing it"
printf '%s  quis\n' "$new_sha" >"$stage/record" || fail "cannot write $stage/record"
if [ "$force$update" != 00 ]; then
  not_a_file && fail "$dest is a symbolic link or a folder; refusing to replace a link or a folder, even with --force"
  if [ "$update" = 1 ]; then
    downloaded_and_unchanged || fail "$dest changed during the update, so it is left alone"
  fi
  mv -f "$binary" "$dest" || fail "cannot move quis into $dest"
else
  # A hard link never replaces an existing file, so a quis that appeared meanwhile is kept.
  if ! ln "$binary" "$dest" 2>/dev/null; then
    [ -e "$dest" ] || [ -L "$dest" ] || fail "cannot install quis as $dest (a hard link in $data/bin failed)"
    fail "$dest already exists and was left alone; run with --force to replace it"
  fi
fi
# The record goes in last: without it (an interrupted install), --update refuses, never guesses.
mv -f "$stage/record" "$record" || fail "installed quis as $dest, but cannot record it in $record, so --update will leave it alone"
printf 'quis-install: installed quis %s (%s) as %s\n' "$version" "$target" "$dest"
printf '  from %s\n  SHA-256 %s, as pinned by this plugin\n' "$url" "$digest"
