# Live Market & Technical Verification Report — NginxSec Guard

- **Cycle:** 89 (2026-12-08 KST)
- **Domain Slug:** `nginx-reverse-proxy-security-auditor`
- **Status:** Stage 1 Scaffolding & Core Engine Verified

## 1. Live Browser Verification Sources
Verified via built-in browser (`AGENTCLIHUB_BROWSER_CLI`) on 2026-12-08:
1. **Official NGINX `ngx_http_ssl_module` Documentation** (`https://nginx.org/en/docs/http/ngx_http_ssl_module.html`)
   - Confirmed official SSL/TLS directives (`ssl_protocols`, `ssl_ciphers`, `ssl_prefer_server_ciphers`) and NGINX ecosystem migration context.
2. **Mozilla Server Side TLS / SSL Configuration Generator** (`https://ssl-config.mozilla.org/`)
   - Confirmed modern TLS 1.2 / TLS 1.3 hardening baselines forbidding SSLv3, TLSv1, and TLSv1.1.

## 2. Product Positioning & 8 Nginx Security Rules
**NginxSec Guard** is a zero-dependency Python CLI + 100% client-side `nginx.conf` security & TLS hardening auditor:
- `NGX-001` (CRITICAL): Off-by-Slash `alias` Path Traversal (`location /dir` without trailing `/` + `alias /path/;`)
- `NGX-002` (CRITICAL): Deprecated SSL/TLS protocols (`SSLv2`/`SSLv3`/`TLSv1`/`TLSv1.1`)
- `NGX-003` (HIGH): Directory listing enabled (`autoindex on;`)
- `NGX-004` (HIGH): Server version disclosure (`server_tokens on;` or missing `server_tokens off;`)
- `NGX-005` (HIGH): Missing or unbounded `client_max_body_size` (`0`) upload DoS risk
- `NGX-006` (HIGH): Missing `limit_req_zone` / `limit_req` rate limiting
- `NGX-007` (CRITICAL): Unsafe `$http_host` / `$arg_` in `proxy_pass` or `proxy_set_header Host $http_host;`
- `NGX-008` (MEDIUM): Missing `Strict-Transport-Security` header or `proxy_read_timeout` guard

## 3. Zero-Cost Online Distribution & Monetization Path
- **Free Open-Core Distribution (Cycle 90):** GitHub Public Repo (`OnTechnologyCo/nginxsec-guard`), GitHub Release ZIP, and 100% client-side GitHub Pages `nginx.conf` Security Auditor.
- **Monetization:** Open-core freemium (GitHub Sponsors / Gumroad Pro DevSecOps Pack: multi-file `include` resolver, Kubernetes Ingress-NGINX & Gateway API migration auditor, CIS NGINX Benchmark PDF exporter, and CI/CD SARIF gate).
