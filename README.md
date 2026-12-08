# NginxSec Guard

**Zero-Dependency Nginx Reverse Proxy Security & TLS Hardening Auditor (`nginx.conf`).**

- **Live Privacy-Safe Web Auditor (100% Client-Side):** https://ontechnologyco.github.io/nginxsec-guard/
- **Release ZIP:** https://github.com/OnTechnologyCo/nginxsec-guard/releases/tag/v1.0.0

## Why NginxSec Guard?
Subtle `nginx.conf` mistakes expose production servers to off-by-slash `alias` path traversal, deprecated TLSv1/TLSv1.1 downgrades, `autoindex on;` directory leaks, unbounded upload DoS, brute-force attacks, and Host-Header/SSRF injection. `nginxsec-guard` audits `nginx.conf` in milliseconds with zero external dependencies.

## 8 Nginx Security & TLS Rules
| Rule | Severity | Category | Check |
|---|---|---|---|
| `NGX-001` | CRITICAL | Path Traversal | Off-by-Slash `location /dir` + `alias /path/;` mismatch |
| `NGX-002` | CRITICAL | TLS Hardening | Deprecated `SSLv2`/`SSLv3`/`TLSv1`/`TLSv1.1` in `ssl_protocols` |
| `NGX-003` | HIGH | Info Exposure | Directory listing enabled (`autoindex on;`) |
| `NGX-004` | HIGH | Version Disclosure | Missing `server_tokens off;` or set to `on` |
| `NGX-005` | HIGH | Upload DoS | Missing or unbounded `client_max_body_size 0;` |
| `NGX-006` | HIGH | Rate Limiting | Missing `limit_req_zone` / `limit_req` |
| `NGX-007` | CRITICAL | SSRF & Host Injection | Dynamic `$arg_`/`$http_host` in `proxy_pass` or `Host $http_host` |
| `NGX-008` | MEDIUM | Resilience & HSTS | Missing `Strict-Transport-Security` or `proxy_read_timeout` |

## Quickstart (CLI)
```bash
python cli/nginxsec_guard.py samples/hardened_nginx.conf
python cli/nginxsec_guard.py samples/vulnerable_nginx.conf --json
```

## Run Tests
```bash
python -m unittest discover -v
```

## License
MIT
