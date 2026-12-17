#!/usr/bin/env bash
# Checks a real via installation end to end, then removes everything it made.
#
#   bash test/live.sh             automatic checks only
#   bash test/live.sh --browser   also waits for you to open the test service
#                                 in a browser and log in through Cloudflare
#
# It registers one temporary service, tests it, and removes it again. It does
# not touch your other services, the tunnel, DNS, or the Access application.
set -u

BROWSER=0
[ "${1:-}" = "--browser" ] && BROWSER=1

VIA=${VIA:-via}
HOME_DIR=${VIA_HOME:-$HOME/.via}
NAME="selftest-$$"
MARKER="via-selftest-marker-$$-$RANDOM"
SITE=$(mktemp -d)
failed=0
warned=0

pass() { printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2"; failed=$((failed + 1)); }
warn() { printf '  warn  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2"; warned=$((warned + 1)); }
step() { printf '\n%s\n' "$1"; }

cleanup() {
  step "Rolling back"
  if "$VIA" ls --json 2>/dev/null | grep -q "\"name\": \"$NAME\""; then
    if "$VIA" rm "$NAME" >/dev/null 2>&1; then pass "removed the service $NAME"; else fail "could not remove $NAME; run: via rm $NAME"; fi
  else
    pass "no test service left behind"
  fi
  rm -rf "$SITE"
  if "$VIA" ls --json 2>/dev/null | grep -q "\"name\": \"$NAME\""; then fail "$NAME is still registered"; fi
  if pgrep -f "$MARKER" >/dev/null 2>&1; then fail "the test server process is still running" "pkill -f $MARKER"; else pass "test server process is gone"; fi
  printf '\n'
  if [ "$failed" -gt 0 ]; then printf '%s check(s) FAILED, %s warning(s).\n' "$failed" "$warned"; exit 1; fi
  printf 'All checks passed, %s warning(s).\n' "$warned"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)" 2>/dev/null; }

step "Installation"
command -v "$VIA" >/dev/null || { fail "via is not on your PATH"; exit 1; }
command -v python3 >/dev/null || { fail "python3 is needed for the test service"; exit 1; }
pass "via $("$VIA" version)"
STATE=$("$VIA" ls --json 2>&1) || {
  fail "the daemon is not running" "$STATE"
  printf '        Last lines of %s:\n' "$HOME_DIR/daemon.log"
  tail -n 15 "$HOME_DIR/daemon.log" 2>/dev/null | sed 's/^/          /'
  exit 1
}
pass "the daemon answers"
DOMAIN=$(printf '%s' "$STATE" | json "d['domain']")
LOCAL=$(printf '%s' "$STATE" | json "d['local']")
BEFORE=$(printf '%s' "$STATE" | json "len(d['apps'])")
printf '        domain: %s, services before the test: %s\n' "$DOMAIN" "$BEFORE"

step "A temporary service"
printf '<!doctype html><html><head><title>selftest</title></head><body>%s</body></html>\n' "$MARKER" > "$SITE/index.html"
# A plain TCPServer, not http.server: that one looks up the machine's hostname
# before listening, which can take many seconds on macOS.
SERVER="import http.server, socketserver, sys
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
S(('127.0.0.1', 0), http.server.SimpleHTTPRequestHandler).serve_forever()  # $MARKER"
if OUT=$(cd "$SITE" && "$VIA" "$NAME" --timeout 60 python3 -u -c "$SERVER" 2>&1); then
  pass "registered and answering: $NAME"
else
  fail "the service did not become ready" "$OUT"; exit 1
fi
LOCAL_URL=$("$VIA" url --local "$NAME")
PORT=${LOCAL_URL##*:}
BODY=$(curl -s --max-time 10 -H 'Accept: text/html' -H "Host: $NAME.localhost:$PORT" "http://127.0.0.1:$PORT/")
case "$BODY" in *"$MARKER"*) pass "the local address serves the app ($LOCAL_URL)" ;; *) fail "the local address did not serve the app" "$BODY" ;; esac
case "$BODY" in *"/__via/client.js"*) pass "the browser log script is injected into HTML" ;; *) fail "the browser log script was not injected" ;; esac
curl -s --max-time 10 -o /dev/null -X POST -H "Host: $NAME.localhost:$PORT" \
  -d "{\"entries\":[{\"level\":\"error\",\"text\":\"$MARKER from a browser\"}]}" "http://127.0.0.1:$PORT/__via/log"
if "$VIA" logs "$NAME" --json -n 50 | grep -q "$MARKER from a browser"; then pass "browser log entries reach via logs"; else fail "the browser log entry did not appear in via logs"; fi
INDEX=$(curl -s --max-time 10 "http://127.0.0.1:$PORT/__via/state")
case "$INDEX" in *"\"$NAME\""*) pass "the index lists the service" ;; *) fail "the index does not list the service" "$INDEX" ;; esac

if [ "$LOCAL" = "True" ]; then
  step "Public address"
  warn "via is set up with --local, so there is no public address to test"
  exit 0
fi

step "Protection at your machine"
# Talk to the socket cloudflared uses, as if a request had slipped past
# Cloudflare without logging in. via must refuse it.
for HOST in "$DOMAIN" "$NAME.$DOMAIN"; do
  CODE=$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' --unix-socket "$HOME_DIR/tunnel.sock" -H "Host: $HOST" http://via/)
  if [ "$CODE" = 403 ]; then pass "$HOST without a login is refused by via (403)"; else fail "$HOST without a login got $CODE from via, expected 403"; fi
done
CODE=$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' --unix-socket "$HOME_DIR/tunnel.sock" -H "Host: $NAME.$DOMAIN" \
  -H 'Cf-Access-Jwt-Assertion: eyJhbGciOiJub25lIn0.eyJhdWQiOiJ4In0.' http://via/)
if [ "$CODE" = 403 ]; then pass "a forged login token is refused by via (403)"; else fail "a forged login token got $CODE, expected 403"; fi
if grep -q '"access"' "$HOME_DIR/config.json" 2>/dev/null; then pass "an Access application is configured"; else fail "no Access application is configured" "run: via protect <your email address>"; fi
if grep -q '"public": true' "$HOME_DIR/config.json" 2>/dev/null; then fail "--public is set: every service is open to the internet"; fi

step "Public address through Cloudflare"
if grep -q 'Registered tunnel connection' "$HOME_DIR/daemon.log" 2>/dev/null; then
  pass "cloudflared has connected the tunnel"
else
  warn "no tunnel connection found in $HOME_DIR/daemon.log" "$(tail -n 3 "$HOME_DIR/daemon.log" 2>/dev/null)"
fi
for HOST in "$DOMAIN" "$NAME.$DOMAIN"; do
  RESULT=$(curl -s --max-time 20 -o /dev/null -w '%{http_code} %{redirect_url}' "https://$HOST/" 2>&1)
  case "$RESULT" in
    302*cloudflareaccess.com*) pass "https://$HOST sends visitors to the Cloudflare login" ;;
    000*) fail "https://$HOST could not be reached" "DNS can take a few minutes after setup. Got: $RESULT" ;;
    200*) fail "https://$HOST answered without asking for a login" "$RESULT" ;;
    *) fail "https://$HOST did not redirect to the Cloudflare login" "$RESULT" ;;
  esac
done
LEAK=$(curl -s --max-time 20 "https://$NAME.$DOMAIN/")
case "$LEAK" in *"$MARKER"*) fail "the app's content is readable from the internet without a login" ;; *) pass "the app's content is not readable without a login" ;; esac

if [ "$BROWSER" = 1 ]; then
  step "Through a real login"
  SEEN=$("$VIA" logs "$NAME" --json -n 1000 | grep -c '"GET / HTTP')
  printf '        Open this in a browser and log in with the emailed code:\n\n            https://%s.%s/\n\n        Waiting up to 3 minutes for the page to load...\n' "$NAME" "$DOMAIN"
  ARRIVED=0
  for _ in $(seq 1 90); do
    NOW=$("$VIA" logs "$NAME" --json -n 1000 | grep -c '"GET / HTTP')
    if [ "$NOW" -gt "$SEEN" ]; then ARRIVED=1; break; fi
    sleep 2
  done
  if [ "$ARRIVED" = 1 ]; then pass "a logged-in request travelled Cloudflare -> tunnel -> via -> the app"; else fail "no request arrived through the public address within 3 minutes"; fi
fi
