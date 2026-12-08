(function () {
  "use strict";

  const SEVERITY_PENALTY = { CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 };

  const SAMPLE_VULNERABLE = [
    "http {",
    "    server_tokens on;",
    "    client_max_body_size 0;",
    "",
    "    server {",
    "        listen 443 ssl;",
    "        server_name legacy.acme.example;",
    "",
    "        ssl_protocols TLSv1 TLSv1.1 TLSv1.2;",
    "",
    "        location /files {",
    "            alias /var/www/files/;",
    "            autoindex on;",
    "        }",
    "",
    "        location /api/ {",
    "            proxy_pass http://$arg_target;",
    "            proxy_set_header Host $http_host;",
    "        }",
    "    }",
    "}"
  ].join("\n");

  const SAMPLE_HARDENED = [
    "http {",
    "    server_tokens off;",
    "    client_max_body_size 10m;",
    "    limit_req_zone $binary_remote_addr zone=api_limit:10m rate=10r/s;",
    "",
    "    server {",
    "        listen 443 ssl;",
    "        server_name app.acme.example;",
    "",
    "        ssl_protocols TLSv1.2 TLSv1.3;",
    '        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;',
    "",
    "        location /files/ {",
    "            alias /var/www/files/;",
    "            autoindex off;",
    "        }",
    "",
    "        location /api/ {",
    "            limit_req zone=api_limit burst=20 nodelay;",
    "            proxy_pass http://backend_upstream;",
    "            proxy_set_header Host $host;",
    "            proxy_read_timeout 30s;",
    "        }",
    "    }",
    "}"
  ].join("\n");

  function stripComments(conf) {
    return String(conf || "").split(/\r?\n/).map(function (ln) {
      return ln.split("#")[0];
    }).join("\n");
  }

  function auditNginx(conf) {
    const cleaned = stripComments(conf);
    const findings = [];

    // NGX-001: Off-by-Slash alias path traversal
    const locRe = /\blocation\s+(?:=\s*|~\*?\s*|\^~\s*)?(\/[^\s{;]*)\s*\{([^{}]*)\}/gi;
    const offBySlash = [];
    let m;
    while ((m = locRe.exec(cleaned)) !== null) {
      const locPath = m[1];
      const body = m[2];
      const aliasM = /\balias\s+([^;\s]+)\s*;/i.exec(body);
      if (aliasM) {
        const aliasPath = aliasM[1];
        if (!locPath.endsWith("/") && aliasPath.endsWith("/")) {
          offBySlash.push("location " + locPath + " -> alias " + aliasPath);
        }
      }
    }
    if (offBySlash.length > 0) {
      findings.push({
        rule_id: "NGX-001",
        severity: "CRITICAL",
        category: "Path Traversal",
        message: "Off-by-Slash alias path traversal vulnerability: " + offBySlash.slice(0, 3).join(", ") + ".",
        remediation: "Add a trailing slash to the location prefix (e.g., 'location /files/ { alias /var/www/files/; }') or use 'root'."
      });
    }

    // NGX-002: Deprecated SSL/TLS protocols
    const sslRe = /\bssl_protocols\s+([^;]+);/gi;
    const badProtos = new Set();
    let sm;
    while ((sm = sslRe.exec(cleaned)) !== null) {
      const protoRe = /\b(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1|TLSv1(?![.\d]))/gi;
      let pm;
      while ((pm = protoRe.exec(sm[1])) !== null) {
        badProtos.add(pm[1]);
      }
    }
    if (badProtos.size > 0) {
      findings.push({
        rule_id: "NGX-002",
        severity: "CRITICAL",
        category: "TLS Hardening",
        message: "Deprecated SSL/TLS protocol(s) enabled: " + Array.from(badProtos).sort().join(", ") + ".",
        remediation: "Restrict to modern protocols: 'ssl_protocols TLSv1.2 TLSv1.3;'."
      });
    }

    // NGX-003: autoindex on
    if (/\bautoindex\s+on\s*;/i.test(cleaned)) {
      findings.push({
        rule_id: "NGX-003",
        severity: "HIGH",
        category: "Information Exposure",
        message: "'autoindex on;' exposes raw directory listings to public visitors.",
        remediation: "Disable directory browsing with 'autoindex off;'."
      });
    }

    // NGX-004: server_tokens
    if (/\bserver_tokens\s+on\s*;/i.test(cleaned) || !/\bserver_tokens\s+off\s*;/i.test(cleaned)) {
      findings.push({
        rule_id: "NGX-004",
        severity: "HIGH",
        category: "Version Disclosure",
        message: "Nginx version disclosure: 'server_tokens off;' is missing or set to 'on'.",
        remediation: "Set 'server_tokens off;' inside the http or server block."
      });
    }

    // NGX-005: client_max_body_size
    const bodyM = /\bclient_max_body_size\s+([^;\s]+)\s*;/i.exec(cleaned);
    if (!bodyM || bodyM[1] === "0") {
      findings.push({
        rule_id: "NGX-005",
        severity: "HIGH",
        category: "Upload DoS Protection",
        message: "Missing or unbounded 'client_max_body_size' (0 disables body size limits).",
        remediation: "Set an explicit upload cap such as 'client_max_body_size 10m;'."
      });
    }

    // NGX-006: limit_req_zone / limit_req
    if (!/\blimit_req(_zone)?\b/i.test(cleaned)) {
      findings.push({
        rule_id: "NGX-006",
        severity: "HIGH",
        category: "Rate Limiting / DDoS",
        message: "No 'limit_req_zone' / 'limit_req' rate limiting configured.",
        remediation: "Define 'limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;' and apply 'limit_req'."
      });
    }

    // NGX-007: SSRF / Host-Header injection
    const unsafeProxy = [];
    if (/\bproxy_pass\s+[^;]*\$(http_host|arg_|host)\b/i.test(cleaned)) {
      unsafeProxy.push("dynamic variable in proxy_pass");
    }
    if (/\bproxy_set_header\s+Host\s+\$http_host\s*;/i.test(cleaned)) {
      unsafeProxy.push("proxy_set_header Host $http_host (spoofable)");
    }
    if (unsafeProxy.length > 0) {
      findings.push({
        rule_id: "NGX-007",
        severity: "CRITICAL",
        category: "SSRF & Host Injection",
        message: "Unsafe proxy forwarding: " + unsafeProxy.join("; ") + ".",
        remediation: "Forward to fixed upstream blocks and use '$host' rather than '$http_host'."
      });
    }

    // NGX-008: HSTS & proxy_read_timeout
    const missingGuards = [];
    if (!/\badd_header\s+Strict-Transport-Security\b/i.test(cleaned)) {
      missingGuards.push("Strict-Transport-Security header");
    }
    if (/\bproxy_pass\b/i.test(cleaned) && !/\bproxy_read_timeout\b/i.test(cleaned)) {
      missingGuards.push("proxy_read_timeout");
    }
    if (missingGuards.length > 0) {
      findings.push({
        rule_id: "NGX-008",
        severity: "MEDIUM",
        category: "Resilience & HSTS",
        message: "Missing hardening directive(s): " + missingGuards.join(", ") + ".",
        remediation: 'Add \'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\' and \'proxy_read_timeout 30s;\'.'
      });
    }

    const penalty = findings.reduce(function (acc, f) {
      return acc + (SEVERITY_PENALTY[f.severity] || 10);
    }, 0);
    const score = Math.max(0, 100 - penalty);
    const hasCritical = findings.some(function (f) { return f.severity === "CRITICAL"; });
    const grade = score >= 85 && !hasCritical ? "HARDENED" : score >= 50 ? "NEEDS_HARDENING" : "VULNERABLE";

    return { score: score, grade: grade, findings: findings };
  }

  function renderAudit(conf) {
    const report = auditNginx(conf);
    const banner = document.getElementById("scoreBanner");
    const list = document.getElementById("findingsList");

    while (list.firstChild) list.removeChild(list.firstChild);

    banner.className = "score-banner " + (report.grade === "HARDENED" ? "pass" : report.grade === "NEEDS_HARDENING" ? "warn" : "fail");
    banner.textContent = "Nginx Security Score: " + report.score + "/100 (" + report.grade + ") · " + report.findings.length + " finding(s)";

    if (report.findings.length === 0) {
      const li = document.createElement("li");
      li.className = "finding-item";
      li.textContent = "PASS: All 8 Nginx reverse proxy security & TLS hardening checks satisfied.";
      list.appendChild(li);
      return;
    }

    report.findings.forEach(function (f) {
      const li = document.createElement("li");
      li.className = "finding-item";

      const head = document.createElement("div");
      head.className = "finding-head";

      const sev = document.createElement("span");
      sev.className = "sev sev-" + f.severity;
      sev.textContent = f.severity;

      const title = document.createElement("span");
      title.textContent = f.rule_id + " · " + f.category;

      head.appendChild(sev);
      head.appendChild(title);

      const msg = document.createElement("p");
      msg.className = "finding-msg";
      msg.textContent = f.message;

      const fix = document.createElement("p");
      fix.className = "finding-fix";
      fix.textContent = "Fix: " + f.remediation;

      li.appendChild(head);
      li.appendChild(msg);
      li.appendChild(fix);
      list.appendChild(li);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    const input = document.getElementById("confInput");
    document.getElementById("auditBtn").addEventListener("click", function () {
      renderAudit(input.value);
    });
    document.getElementById("loadVulnerableBtn").addEventListener("click", function () {
      input.value = SAMPLE_VULNERABLE;
      renderAudit(input.value);
    });
    document.getElementById("loadHardenedBtn").addEventListener("click", function () {
      input.value = SAMPLE_HARDENED;
      renderAudit(input.value);
    });
    document.getElementById("fileInput").addEventListener("change", function (ev) {
      const file = ev.target.files && ev.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = function () {
        input.value = String(reader.result || "");
        renderAudit(input.value);
      };
      reader.readAsText(file);
    });

    input.value = SAMPLE_VULNERABLE;
    renderAudit(input.value);
  });
})();
