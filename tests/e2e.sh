#!/usr/bin/env bash
# End-to-end test: starts a real sandbox and checks what it can read, write
# and reach. Needs nix, bwrap (PATH or DONJON_BWRAP), python3 and Internet
# access.
#   tests/e2e.sh [path/to/donjon]
set -euo pipefail

donjon=$(realpath "${1:-target/debug/donjon}")
t=$(mktemp -d)
pids=()
trap 'kill "${pids[@]}" 2>/dev/null; rm -rf "$t"' EXIT

export XDG_CONFIG_HOME=$t/config XDG_STATE_HOME=$t/state
mkdir -p "$XDG_CONFIG_HOME/donjon" "$t/work/.git/hooks" "$t/data" "$t/web" "$t/disposable"
echo "[core]" > "$t/work/.git/config"
mkdir -p "$t/work/frozen"
echo secret > "$t/outside-sandbox"
echo readable > "$t/data/f"
echo hello > "$t/web/index.html"

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
declared=$(free_port)
undeclared=$(free_port)
# An address of this machine other than loopback stands in for a LAN host.
lan=$(python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("192.0.2.1", 9)); print(s.getsockname()[0])')
lanport=$(free_port)
python3 -m http.server -d "$t/web" --bind "$lan" "$lanport" >/dev/null 2>&1 &
pids+=($!)
for p in "$declared" "$undeclared"; do
    python3 -m http.server -d "$t/web" --bind 127.0.0.1 "$p" >/dev/null 2>&1 &
    pids+=($!)
done
sleep 1

cat > "$XDG_CONFIG_HOME/donjon/e2e.toml" <<EOF
[run]
nixpkgs = "nixos-26.11"
packages = ["curl"]

[fs]
home = "$t/home"
rw = ["$t/work"]
ro = ["$t/data", "$t/work/frozen"]
cow = ["$t/disposable"]

[net]
domains = ["cache.nixos.org"]
host_ports = [$declared]
hosts = ["$lan"]

[env]
E2E = "~/x"
EOF

out=$(cd "$t/work" && "$donjon" e2e <<EOF
echo "dir=\$PWD"
echo ok > written && echo "rw=ok"
(echo x > "$t/data/g") 2>/dev/null && echo "ro=writable" || echo "ro=protected"
echo x > "$t/disposable/g" && echo "cow=ok"
cat "$t/data/f" >/dev/null && echo "ro=readable"
test -e "$t/outside-sandbox" && echo "outside=visible" || echo "outside=invisible"
test -e ~/.ssh -o -e ~/.config && echo "home=real" || echo "home=empty"
test -e /etc/shadow -o -e /run/dbus -o -n "\$(ls -A \$XDG_RUNTIME_DIR)" && echo "host=visible" || echo "host=invisible"
echo "allowed=\$(curl -s -m 20 -o /dev/null -w '%{http_code}' https://cache.nixos.org/nix-cache-info)"
curl -s -m 20 -o /dev/null https://example.com && echo "denied=passed" || echo "denied=blocked"
echo "port=\$(curl -s -m 10 http://127.0.0.1:$declared/)"
curl -s -m 5 -o /dev/null http://127.0.0.1:$undeclared/ && echo "otherport=passed" || echo "otherport=blocked"
echo "address=\$(curl -s -m 10 http://$lan:$lanport/)"
curl -sf -m 5 -o /dev/null http://192.0.2.1/ && echo "otheraddress=passed" || echo "otheraddress=blocked"
(exec 3<>/dev/tcp/$lan/$lanport) 2>/dev/null && echo "rawtcp=ok" || echo "rawtcp=blocked"
(exec 3<>/dev/tcp/192.0.2.1/80) 2>/dev/null && echo "otherrawtcp=passed" || echo "otherrawtcp=blocked"
curl -s -m 5 -o /dev/null --noproxy '*' https://1.1.1.1 && echo "direct=passed" || echo "direct=blocked"
(echo x >> .git/config) 2>/dev/null && echo "gitconfig=writable" || echo "gitconfig=protected"
(touch .git/hooks/pre-commit) 2>/dev/null && echo "githooks=writable" || echo "githooks=protected"
(mv .git .git2) 2>/dev/null && echo "gitrenamed=yes" || echo "gitrenamed=no"
touch .git/index && echo "gitindex=ok"
(touch frozen/x) 2>/dev/null && echo "rounderrw=writable" || echo "rounderrw=protected"
echo "env=\$E2E"
echo "shim=\$(systemd-run --user --scope -p MemoryMax=1M -- echo in-place)"
EOF
)
echo "$out"

failed=0
expect() { grep -qxF "$1" <<<"$out" || { echo "FAILED: expected \"$1\"" >&2; failed=1; }; }
expect "dir=$t/work"
expect "rw=ok"
expect "ro=protected"
expect "ro=readable"
expect "cow=ok"
expect "outside=invisible"
expect "home=empty"
expect "host=invisible"
expect "allowed=200"
expect "denied=blocked"
expect "port=hello"
expect "otherport=blocked"
expect "address=hello"
expect "otheraddress=blocked"
expect "rawtcp=ok"
expect "otherrawtcp=blocked"
expect "direct=blocked"
expect "gitconfig=protected"
expect "githooks=protected"
expect "gitrenamed=no"
expect "gitindex=ok"
expect "rounderrw=protected"
expect "env=$HOME/x"
expect "shim=in-place"
[[ ! -e $t/disposable/g ]] || { echo "FAILED: disposable write reached the host" >&2; failed=1; }
[[ $(cat "$t/work/written") == ok ]] || { echo "FAILED: write missing on the host" >&2; failed=1; }

log=$("$donjon" log e2e)
echo "$log"
grep -q "example.com:443" <<<"$log" || { echo "FAILED: denial not logged" >&2; failed=1; }
grep -q "^── Session 1 of 1 ── 20.* ── exit 0$" <<<"$log" || { echo "FAILED: session header" >&2; failed=1; }
grep -Eq "^    [0-9]{2}:[0-9]{2}:[0-9]{2} .* example.com:443 " <<<"$log" || { echo "FAILED: time of the denial" >&2; failed=1; }
"$donjon" log e2e --detail | grep -Eq "^    [0-9:]{8}  DENIED  192.0.2.1:80 " || { echo "FAILED: detailed log" >&2; failed=1; }
"$donjon" show e2e

[[ $(cd "$t/work" && "$donjon" e2e -- sh -c 'echo command-$DONJON') == command-e2e ]] ||
    { echo "FAILED: donjon NAME -- CMD" >&2; failed=1; }

before=$(cat "$XDG_CONFIG_HOME/donjon/e2e.lock")
echo true | (cd "$t/work" && "$donjon" e2e)
[[ $before == "$(cat "$XDG_CONFIG_HOME/donjon/e2e.lock")" ]] || { echo "FAILED: lock rewritten for no reason" >&2; failed=1; }

# A declared command and its menu entry.
sed -i 's|^packages = .*|&\ncommand = ["sh", "-c", "echo declared-$DONJON-$0", "~/x"]|' "$XDG_CONFIG_HOME/donjon/e2e.toml"
printf '\n[launcher]\nname = "E2E"\nicon = "~/icon.png"\n' >> "$XDG_CONFIG_HOME/donjon/e2e.toml"
[[ $(cd "$t/work" && "$donjon" e2e) == "declared-e2e-$HOME/x" ]] ||
    { echo "FAILED: run.command" >&2; failed=1; }
[[ $(cd "$t/work" && echo 'echo shell-$DONJON' | "$donjon" e2e --shell) == shell-e2e ]] ||
    { echo "FAILED: donjon NAME --shell" >&2; failed=1; }
[[ $before == "$(cat "$XDG_CONFIG_HOME/donjon/e2e.lock")" ]] || { echo "FAILED: lock rewritten by run.command" >&2; failed=1; }
XDG_DATA_HOME=$t/share "$donjon" launcher e2e
entry=$t/share/applications/donjon-e2e.desktop
grep -qx "Exec=donjon e2e" "$entry" && grep -qx "Name=E2E" "$entry" && grep -qx "Icon=$HOME/icon.png" "$entry" ||
    { echo "FAILED: menu entry" >&2; failed=1; }

# File trace: a hidden path that exists on the host, and a refused write.
sed -i 's|^cow = .*|&\ntrace = true|' "$XDG_CONFIG_HOME/donjon/e2e.toml"
(cd "$t/work" && "$donjon" e2e -- sh -c "cat $t/outside-sandbox; cat $t/never-existed; echo x > $t/data/g; exit 3") 2>/dev/null &&
    { echo "FAILED: exit status under the file trace" >&2; failed=1; }
files=$("$donjon" log e2e --files)
echo "$files"
grep -Eq "^    [0-9:]{8} +1  $t/outside-sandbox  \\(cat\\)$" <<<"$files" || { echo "FAILED: hidden path not shown" >&2; failed=1; }
grep -Eq "^    [0-9:]{8} +1  $t/data/g  EROFS " <<<"$files" || { echo "FAILED: refused write not shown" >&2; failed=1; }
grep -Eq "^    .*never-existed" <<<"$files" && { echo "FAILED: a path missing on both sides is shown" >&2; failed=1; }
grep -q "── exit 3$" <<<"$files" || { echo "FAILED: exit status of the traced command" >&2; failed=1; }

(( failed )) && exit 1
echo "End-to-end test passed."
