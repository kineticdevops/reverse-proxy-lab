# Reverse Proxy Engineering lab

A Docker Compose lab for the three-part [Reverse Proxy Engineering](https://kineticdevops.com/journal/reverse-proxy-engineering-understanding-proxy-architecture/) series on Kinetic DevOps. It builds the topology from the articles on your own machine and includes a check script that compares what the articles say should happen with what the lab actually does. The check can fail; that is the point.

## Topology

```
 corp (internal)            internet                    dmz (internal)       private (internal)
 ┌─────────────┐   ┌──────────────────────────────┐   ┌──────────────┐   ┌──────────────────┐
 │ corp-client ├──►│ squid ──► sites (allowed/    │   │              │   │                  │
 └─────────────┘   │           blocked.example.test)   │              │   │                  │
                   │ client ──► edge ──────────────┼──►│   haproxy ───┼──►│ origin1  origin2 │
                   │            nginx + ModSecurity │   │              │   │                  │
                   └──────────────────────────────┘   └──────────────┘   └──────────────────┘
```

Networks marked internal have no route out. The origins are attached only to `private`, so the internet-side client cannot reach them at all: origin protection is enforced by the topology, not by a rule you could forget.

| Container | Image | Role in the series |
|---|---|---|
| `squid` | `ubuntu/squid` | Part 1: outbound allow-list for the corp network |
| `sites` | `nginx` | Simulated public sites (one approved, one not) |
| `edge` | `owasp/modsecurity-crs` (nginx) | Parts 2–3: hostname routing, TLS, header policy, WAF, rate limiting |
| `haproxy` | `haproxy` | Parts 1–3: load balancing with active health checks |
| `origin1`, `origin2` | `traefik/whoami` | Private applications that echo the request they receive |
| `client`, `corp-client` | `curlimages/curl` | Test clients on the internet and corp networks |
| `certs` | `alpine` | Creates a throwaway lab CA and certificates on first run |

## Lab guide

[`docs/lab-guide.pdf`](docs/lab-guide.pdf) walks through every check by hand, with the exact commands and the output to expect, then answers each break-it exercise. Every command and output in it was captured from this lab. The source is `docs/lab-guide.html`; regenerate the PDF with `python3 docs/render-guide.py "$PWD/docs/lab-guide.html" docs/lab-guide.pdf` (needs Playwright and Chrome).

## Run it

Requirements: Docker with Compose v2 (Docker Desktop or OrbStack on macOS, including Apple silicon). Nothing else; no account or cloud access.

```bash
git clone https://github.com/kineticdevops/reverse-proxy-lab.git && cd reverse-proxy-lab
docker compose up -d && ./check.sh
```

`./check.sh` prints a PASS or FAIL line for each claim and exits non-zero if any fail. Tear down with `docker compose down -v`; delete `certs/` to regenerate certificates.

## What is checked

| Part | Check | Expected |
|---|---|---|
| 1 | Approved destination through Squid | 200 |
| 1 | Unapproved destination | Refused at `CONNECT` (Squid answers 403) |
| 1 | Corp client without the proxy | No route |
| 2 | `www.example.test` through edge and HAProxy | Answered by an origin |
| 2 | Unknown hostname | TLS handshake refused |
| 2 | Spoofed `X-Forwarded-For` | Overwritten at the edge |
| 2 | Backend certificate from an untrusted CA | 502 |
| 2 | Origin from the internet side | Unreachable |
| 3 | SQL injection probe | 403 from ModSecurity + CRS |
| 3 | Same text in the excluded search field | Allowed |
| 3 | Same text in another parameter on that path | 403 |
| 3 | Login burst | 429 |
| 3 | Request ID at the client and at the origin | Identical |
| 3 | Origin failing its health check | Leaves rotation |

## Break it on purpose

Each change below makes at least one check fail. Make it, `docker compose up -d --force-recreate <service>`, run `./check.sh`, read the failure, then revert.

**Part 1**
- In `config/squid/squid.conf`, add `blocked.example.test` to `approved_sites`.
- Move `http_access deny all` above the allow line and see what order means.

**Part 2**
- In `config/edge/edge.conf.template`, change `X-Forwarded-For $remote_addr` to `$proxy_add_x_forwarded_for`. The spoofed address now reaches the origin.
- Remove the `ssl_reject_handshake` server block. Unknown names now land on the first published site.
- Set `proxy_ssl_verify off` in the `badverify` server. The 502 disappears: the leg is still encrypted, but the proxy no longer knows who it is talking to.
- Remove `proxy_ssl_session_reuse off` from **both** edge server blocks and rerun. The bad host now returns 200: nginx caches TLS sessions per upstream server, so `badverify` resumes a session the `www` server already verified, and the wrong CA is never consulted. Removing it from `badverify` alone is not enough, because `www` then saves no session to borrow. Server blocks that share an upstream share its session cache, so give a backend its own upstream when it needs its own trust policy.
- Attach `origin1` to the `internet` network in `compose.yaml`. The origin is now reachable around the proxy.

**Part 3**
- Set `MODSEC_RULE_ENGINE: "DetectionOnly"` on `edge`. Probes pass, but the audit log still records the rules that matched, with `"is_interrupted":false`: `docker compose logs --no-log-prefix edge | grep -oE '"ruleId":"[0-9]+"' | sort | uniq -c`.
- Change the exclusion in `config/modsecurity/exclusions-before-crs.conf` to cover all `ARGS`. The third WAF check now fails: the exclusion is too broad.
- Remove `limit_req_status 429;`. The burst is still limited, but with 503, which monitoring reads as an outage.
- Mark an origin unhealthy by hand and watch HAProxy remove it:
  `docker compose exec haproxy wget -qO- --post-data=500 http://origin1/health` (restore with `200`).

## Notes and limits

- The edge listens on 8443 because the CRS image runs nginx unprivileged. Port 8443 is also published on your machine; add `127.0.0.1 www.example.test` to `/etc/hosts` and trust `certs/lab-ca.crt` if you want to browse it.
- Certificates are throwaway and expire after 30 days. Never reuse them.
- The lab demonstrates behavior; it is not a hardened production configuration. CRS runs at paranoia level 1 with the default anomaly threshold of 5.
- Image versions are listed in each CI run under "Image versions under test".

## License

MIT. See [LICENSE](LICENSE).
