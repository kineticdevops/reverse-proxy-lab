#!/usr/bin/env bash
# Compares what the Reverse Proxy Engineering series says should happen
# with what the running lab actually does. Exits non-zero on any mismatch.
set -uo pipefail
cd "$(dirname "$0")"

DC="docker compose"
PASS=0; FAIL=0
GREEN=$'\e[32m'; RED=$'\e[31m'; DIM=$'\e[2m'; OFF=$'\e[0m'
[ -t 1 ] || { GREEN=""; RED=""; DIM=""; OFF=""; }

# Run curl from the internet-side client, or from the corp client.
c()    { $DC exec -T client      curl -s --max-time 8 --cacert /certs/lab-ca.crt "$@"; }
corp() { $DC exec -T corp-client curl -s --max-time 8 --cacert /certs/lab-ca.crt "$@"; }
EDGE="--connect-to ::edge:8443"

check() { # part, description, expected, observed
  if [ "$3" == "$4" ]; then
    PASS=$((PASS+1)); printf "%sPASS%s  [%s] %s\n" "$GREEN" "$OFF" "$1" "$2"
  else
    FAIL=$((FAIL+1)); printf "%sFAIL%s  [%s] %s\n      expected: %s\n      observed: %s\n" "$RED" "$OFF" "$1" "$2" "$3" "$4"
  fi
}

echo "Waiting for the edge and both origins to be healthy..."
for i in $(seq 1 45); do
  code=$(c -o /dev/null -w '%{http_code}' $EDGE https://www.example.test/ 2>/dev/null)
  [ "$code" = "200" ] && break; sleep 2
done
sleep 5

echo; echo "${DIM}Part 1: forward proxy${OFF}"
code=$(corp -o /dev/null -w '%{http_code}' -x http://squid:3128 https://allowed.example.test/)
check P1 "Approved destination is reachable through Squid" 200 "$code"

code=$(corp -o /dev/null -w '%{http_connect}' -x http://squid:3128 https://blocked.example.test/ 2>/dev/null)
check P1 "Unapproved destination is refused at CONNECT (proxy answers 403)" 403 "$code"

corp -o /dev/null https://allowed.example.test/ 2>/dev/null; rc=$?
[ "$rc" -ne 0 ] && got=blocked || got=reachable
check P1 "Corp client cannot bypass the proxy" blocked "$got"

echo; echo "${DIM}Part 2: publishing, TLS and origin protection${OFF}"
body=$(c $EDGE https://www.example.test/)
echo "$body" | grep -Eq '^Name: origin[12]$' && got=origin || got="no origin in response"
check P2 "Published name is routed through the edge and HAProxy to an origin" origin "$got"

c -o /dev/null --connect-to ::edge:8443 https://nothing.example.test/ 2>/dev/null; rc=$?
check P2 "Unknown hostname is refused at the TLS handshake (curl exit 35)" 35 "$rc"

body=$(c $EDGE -H 'X-Forwarded-For: 198.51.100.66' https://www.example.test/)
echo "$body" | grep -q '198.51.100.66' && got="spoofed address reached origin" || got="overwritten"
check P2 "Client-supplied X-Forwarded-For is overwritten at the edge" overwritten "$got"

code=$(c -o /dev/null -w '%{http_code}' $EDGE https://badverify.example.test/)
check P2 "Backend TLS signed by an untrusted CA is rejected (502)" 502 "$code"

c -o /dev/null http://origin1/ 2>/dev/null; rc=$?
[ "$rc" -ne 0 ] && got=unreachable || got=reachable
check P2 "Origins cannot be reached from the internet side" unreachable "$got"

echo; echo "${DIM}Part 3: WAF, rate limiting, health checks, observability${OFF}"
code=$(c -o /dev/null -w '%{http_code}' $EDGE "https://www.example.test/?id=1%27%20OR%20%271%27%3D%271")
check P3 "SQL injection probe is blocked by ModSecurity + CRS" 403 "$code"

code=$(c -o /dev/null -w '%{http_code}' $EDGE "https://www.example.test/api/search?q=1%27%20OR%20%271%27%3D%271")
check P3 "Same text in the excluded search field (q on /api/search) is allowed" 200 "$code"

code=$(c -o /dev/null -w '%{http_code}' $EDGE "https://www.example.test/api/search?id=1%27%20OR%20%271%27%3D%271")
check P3 "...but other parameters on that path are still inspected" 403 "$code"

codes=$($DC exec -T client sh -c 'for i in $(seq 1 12); do curl -s -o /dev/null -w "%{http_code} " --cacert /certs/lab-ca.crt --connect-to ::edge:8443 https://www.example.test/login; done')
echo "$codes" | grep -q 429 && got=429 || got="no 429 in: $codes"
check P3 "Login burst is rate-limited with 429" 429 "$got"

hdrs=$(c -D - -o /tmp/body $EDGE https://www.example.test/)
rid=$(echo "$hdrs" | tr -d '\r' | awk -F': ' 'tolower($1)=="x-request-id"{print $2}')
origin_rid=$($DC exec -T client sh -c 'cat /tmp/body' | tr -d '\r' | awk -F': ' 'tolower($1)=="x-request-id"{print $2}')
[ -n "$rid" ] && [ "$rid" = "$origin_rid" ] && got=match || got="edge=$rid origin=$origin_rid"
check P3 "Request ID returned to the client matches the one the origin received" match "$got"

$DC exec -T haproxy wget -q -O /dev/null --post-data=500 http://origin1/health
sleep 7
names=$($DC exec -T client sh -c 'for i in $(seq 1 8); do curl -s --cacert /certs/lab-ca.crt --connect-to ::edge:8443 https://www.example.test/ | grep "^Name:"; done' | sort -u | tr -d '\r' | xargs)
$DC exec -T haproxy wget -q -O /dev/null --post-data=200 http://origin1/health
check P3 "Origin failing its health check leaves rotation" "Name: origin2" "$names"

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
