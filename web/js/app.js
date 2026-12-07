(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const state = {
    lastIssuedToken: null,
  };

  function b64urlEncodeStr(text) {
    const bytes = new TextEncoder().encode(text);
    let binary = "";
    for (const b of bytes) {
      binary += String.fromCharCode(b);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function b64urlDecodeStr(seg) {
    if (!seg || seg.length % 4 === 1) {
      throw new Error("Invalid Base64URL length");
    }
    const b64 = seg.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (seg.length % 4)) % 4);
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder().decode(bytes);
  }

  async function apiFetch(url, options = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    const data = await res.json();
    if (!res.ok) {
      const msg = data?.error?.message || `HTTP ${res.status}`;
      throw new Error(msg);
    }
    return data;
  }

  function createPill(text, variant) {
    const span = document.createElement("span");
    span.className = `pill pill-${variant}`;
    span.textContent = text;
    return span;
  }

  function formatUtc(epochSec) {
    if (!epochSec) return "—";
    return new Date(epochSec * 1000).toISOString().replace("T", " ").slice(0, 19);
  }

  function updateLiveTokenPreview() {
    const raw = $("tokenInput").value.trim();
    const preview = $("segmentedTokenPreview");
    const headerEl = $("decodedHeader");
    const payloadEl = $("decodedPayload");
    preview.replaceChildren();

    if (!raw) {
      headerEl.textContent = "{}";
      payloadEl.textContent = "{}";
      return;
    }

    const parts = raw.split(".");
    const segClasses = ["seg-h", "seg-p", "seg-s"];
    parts.forEach((part, idx) => {
      if (idx > 0) {
        const dot = document.createElement("span");
        dot.className = "seg-dot";
        dot.textContent = ".";
        preview.appendChild(dot);
      }
      const span = document.createElement("span");
      span.className = segClasses[idx] || "seg-dot";
      span.textContent = part || "<empty>";
      preview.appendChild(span);
    });

    try {
      headerEl.textContent = JSON.stringify(JSON.parse(b64urlDecodeStr(parts[0] || "")), null, 2);
    } catch (err) {
      headerEl.textContent = `Decode error: ${err.message}`;
    }

    try {
      payloadEl.textContent = JSON.stringify(JSON.parse(b64urlDecodeStr(parts[1] || "")), null, 2);
    } catch (err) {
      payloadEl.textContent = `Decode error: ${err.message}`;
    }
  }

  function renderVerificationResult(res) {
    const banner = $("verifyBanner");
    const pipeline = $("checksPipeline");
    pipeline.replaceChildren();

    const hasWarn = Array.isArray(res.warnings) && res.warnings.length > 0;
    banner.className = "verify-banner " + (res.valid ? (hasWarn ? "verify-warn" : "verify-allow") : "verify-deny");
    banner.replaceChildren();

    const title = document.createElement("strong");
    title.textContent = `${res.outcome} · ${res.reason_code}`;
    banner.appendChild(title);

    const detail = document.createElement("div");
    detail.textContent = `${res.reason_detail} (latency=${res.latency_ms} ms, skew_delta=${res.skew_delta_sec}s, fp=${res.token_fingerprint})`;
    banner.appendChild(detail);

    for (const chk of res.checks || []) {
      const row = document.createElement("div");
      row.className = "check-item";

      const variant = chk.status === "PASS" ? "allow" : chk.status === "WARN" ? "warn" : "deny";
      row.appendChild(createPill(chk.status, variant));

      const name = document.createElement("span");
      name.className = "check-name";
      name.textContent = chk.name;
      row.appendChild(name);

      const msg = document.createElement("span");
      msg.className = "check-detail";
      msg.textContent = `[${chk.code}] ${chk.detail}`;
      row.appendChild(msg);

      pipeline.appendChild(row);
    }
  }

  function applyTamperAttack(attackType) {
    const raw = $("tokenInput").value.trim();
    if (attackType === "malformed") {
      $("tokenInput").value = "eyJhbGciOiJIUzI1NiJ9.malformed-two-segment-token";
      updateLiveTokenPreview();
      return;
    }

    if (!raw || raw.split(".").length !== 3) {
      alert("Mint or paste a 3-segment JWT first before applying a tamper attack.");
      return;
    }

    const [hB64, pB64, sB64] = raw.split(".");
    let header;
    let payload;
    try {
      header = JSON.parse(b64urlDecodeStr(hB64));
      payload = JSON.parse(b64urlDecodeStr(pB64));
    } catch (err) {
      alert(`Cannot parse current token for tampering: ${err.message}`);
      return;
    }

    let nextH = hB64;
    let nextP = pB64;
    let nextS = sB64;

    if (attackType === "alg_none") {
      header.alg = "none";
      nextH = b64urlEncodeStr(JSON.stringify(header));
      nextS = "";
    } else if (attackType === "alg_confusion") {
      header.alg = "RS256";
      nextH = b64urlEncodeStr(JSON.stringify(header));
    } else if (attackType === "escalate_scope") {
      payload.scope = `${payload.scope || ""} admin:keys:write`.trim();
      nextP = b64urlEncodeStr(JSON.stringify(payload));
    } else if (attackType === "mutate_sig") {
      const flip = sB64.endsWith("A") ? "B" : "A";
      nextS = sB64.slice(0, -1) + flip;
    } else if (attackType === "wrong_aud") {
      payload.aud = "billing-internal";
      nextP = b64urlEncodeStr(JSON.stringify(payload));
    } else if (attackType === "retired_kid") {
      header.kid = "k-2026-q1-retired";
      nextH = b64urlEncodeStr(JSON.stringify(header));
    } else if (attackType === "skew_edge") {
      const nowSec = Math.floor(Date.now() / 1000);
      payload.nbf = nowSec - 120;
      payload.exp = nowSec - 12;
      nextP = b64urlEncodeStr(JSON.stringify(payload));
    } else if (attackType === "expired") {
      const nowSec = Math.floor(Date.now() / 1000);
      payload.nbf = nowSec - 900;
      payload.exp = nowSec - 300;
      nextP = b64urlEncodeStr(JSON.stringify(payload));
    }

    $("tokenInput").value = `${nextH}.${nextP}.${nextS}`;
    updateLiveTokenPreview();
  }

  async function issueToken(autoVerify = false) {
    const kidVal = $("issueKid").value;
    const jtiVal = $("issueJti").value.trim();
    const payload = {
      sub: $("issueSub").value.trim(),
      iss: $("issueIss").value.trim(),
      aud: $("issueAud").value.trim(),
      scope: $("issueScope").value.trim(),
      ttl_seconds: Number($("issueTtl").value),
      nbf_offset_seconds: Number($("issueNbfOffset").value),
      allow_non_active_kid: $("issueAllowNonActive").checked,
      scenario_tag: autoVerify ? "studio_issue_and_verify" : "studio_issue",
    };
    if (kidVal) payload.kid = kidVal;
    if (jtiVal) payload.jti = jtiVal;

    const data = await apiFetch("/api/tokens/issue", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    state.lastIssuedToken = data.token;
    $("tokenInput").value = data.token;
    updateLiveTokenPreview();

    if (autoVerify) {
      await verifyCurrentToken("studio_auto_verify");
    } else {
      await refreshTelemetry();
    }
  }

  async function verifyCurrentToken(scenarioTag = "workbench_verify") {
    const token = $("tokenInput").value.trim();
    if (!token) {
      alert("Please mint or paste a JWT first.");
      return null;
    }

    const body = {
      token,
      expected_iss: $("verifyIss").value.trim(),
      expected_aud: $("verifyAud").value.trim(),
      required_scopes: $("verifyScopes").value.trim(),
      clock_skew_seconds: Number($("verifySkew").value),
      enforce_replay: $("verifyEnforceReplay").checked,
      scenario_tag: scenarioTag,
    };

    const result = await apiFetch("/api/tokens/verify", {
      method: "POST",
      body: JSON.stringify(body),
    });
    renderVerificationResult(result);
    await refreshTelemetry();
    return result;
  }

  function renderAnalytics(data) {
    $("kpiTotal").textContent = String(data.total_events);
    $("kpiReplayWindow").textContent = `Active JTI window: ${data.active_replay_jtis}`;
    $("kpiAllowDeny").textContent = `${data.allow_count} / ${data.deny_count}`;
    $("kpiDenyRate").textContent = `Deny rate: ${data.deny_rate_pct}%`;
    $("kpiReplayBlocks").textContent = String(data.replay_blocked_count);

    const lat = data.latency_ms || {};
    $("kpiLatency").textContent = `${lat.p50 ?? 0} / ${lat.p95 ?? 0} / ${lat.p99 ?? 0} ms`;
    $("kpiLatencyMax").textContent = `Avg: ${lat.avg ?? 0} ms · Max: ${lat.max ?? 0} ms`;

    const skew = data.clock_skew_metrics || {};
    $("kpiSkew").textContent = `${skew.grace_allowed ?? 0} / ${skew.skew_rejected ?? 0}`;

    // Failure modes bars
    const chart = $("failureModesChart");
    chart.replaceChildren();
    const modes = data.failure_modes || [];
    if (!modes.length) {
      const empty = document.createElement("p");
      empty.className = "table-footnote";
      empty.textContent = "No rejection events recorded yet.";
      chart.appendChild(empty);
    } else {
      const maxCount = Math.max(...modes.map((m) => m.count), 1);
      for (const mode of modes) {
        const row = document.createElement("div");
        row.className = "bar-row";

        const meta = document.createElement("div");
        meta.className = "bar-meta";

        const label = document.createElement("code");
        label.textContent = `${mode.reason_code} (sev ${mode.severity})`;
        meta.appendChild(label);

        const stats = document.createElement("span");
        stats.textContent = `${mode.count} (${mode.pct_of_denials}% of denials)`;
        meta.appendChild(stats);

        const track = document.createElement("div");
        track.className = "bar-track";
        const fill = document.createElement("div");
        fill.className = "bar-fill";
        fill.style.width = `${Math.max(4, Math.round((mode.count / maxCount) * 100))}%`;
        track.appendChild(fill);

        row.appendChild(meta);
        row.appendChild(track);
        chart.appendChild(row);
      }
    }

    // Latency percentile strip
    const latStrip = $("latencyBars");
    latStrip.replaceChildren();
    for (const [label, key] of [
      ["Min", "min"],
      ["p50", "p50"],
      ["p95", "p95"],
      ["p99", "p99"],
      ["Max", "max"],
    ]) {
      const box = document.createElement("div");
      box.className = "lat-box";
      const sp = document.createElement("span");
      sp.textContent = label;
      const st = document.createElement("strong");
      st.textContent = `${lat[key] ?? 0}ms`;
      box.appendChild(sp);
      box.appendChild(st);
      latStrip.appendChild(box);
    }

    // Keyring table & select options
    const tbody = $("keyringTableBody");
    tbody.replaceChildren();
    const kidSelect = $("issueKid");
    const prevKid = kidSelect.value;
    kidSelect.replaceChildren();
    const defaultOpt = document.createElement("option");
    defaultOpt.value = "";
    defaultOpt.textContent = "Default Active Primary";
    kidSelect.appendChild(defaultOpt);

    for (const k of data.keys || []) {
      const opt = document.createElement("option");
      opt.value = k.kid;
      opt.textContent = `${k.kid} (${k.status})`;
      kidSelect.appendChild(opt);

      const tr = document.createElement("tr");
      const tdKid = document.createElement("td");
      tdKid.className = "mono";
      tdKid.textContent = k.kid;
      tr.appendChild(tdKid);

      const tdStatus = document.createElement("td");
      const variant = k.status === "active" ? "allow" : k.status === "grace" ? "warn" : "deny";
      tdStatus.appendChild(createPill(k.status.toUpperCase(), variant));
      tr.appendChild(tdStatus);

      const tdAlg = document.createElement("td");
      tdAlg.className = "mono";
      tdAlg.textContent = k.alg;
      tr.appendChild(tdAlg);

      const tdNotes = document.createElement("td");
      tdNotes.textContent = k.notes;
      tr.appendChild(tdNotes);

      tbody.appendChild(tr);
    }
    if (prevKid) kidSelect.value = prevKid;
  }

  function renderAuditLogs(data) {
    const tbody = $("auditTableBody");
    tbody.replaceChildren();

    for (const row of data.items || []) {
      const tr = document.createElement("tr");
      tr.title = row.reason_detail || "";

      const cells = [
        [formatUtc(row.created_at), "mono"],
        [row.event_type, "mono"],
        null,
        [row.reason_code, "mono"],
        [row.kid || "—", "mono"],
        [row.alg || "—", "mono"],
        [row.aud || "—", "mono"],
        [row.jti || "—", "mono"],
        [String(row.skew_delta_sec ?? 0), "mono"],
        [`${row.latency_ms ?? 0} ms`, "mono"],
        [row.scenario_tag || "—", ""],
      ];

      cells.forEach((cell, idx) => {
        const td = document.createElement("td");
        if (idx === 2) {
          td.appendChild(createPill(row.outcome, row.outcome === "ALLOW" ? "allow" : "deny"));
        } else {
          if (cell[1]) td.className = cell[1];
          td.textContent = cell[0];
        }
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    }

    $("auditMeta").textContent = `Showing ${(data.items || []).length} of ${data.total} matching audit events.`;
  }

  async function refreshHealth() {
    try {
      const health = await apiFetch("/api/health");
      const badge = $("healthBadge");
      badge.className = "pill pill-allow";
      badge.textContent = `ONLINE · ${health.total_audit_events} events`;
      $("activeKidBadge").textContent = `Active KID: ${health.active_kid || "—"}`;
    } catch (_err) {
      const badge = $("healthBadge");
      badge.className = "pill pill-deny";
      badge.textContent = "OFFLINE";
    }
  }

  async function refreshAuditLogs() {
    const params = new URLSearchParams({ limit: "35", offset: "0" });
    const outcome = $("auditOutcomeFilter").value;
    const search = $("auditSearchInput").value.trim();
    if (outcome) params.set("outcome", outcome);
    if (search) params.set("search", search);

    const data = await apiFetch(`/api/audit-logs?${params.toString()}`);
    renderAuditLogs(data);
  }

  async function refreshTelemetry() {
    const [analytics] = await Promise.all([
      apiFetch("/api/analytics/failure-modes"),
      refreshAuditLogs(),
      refreshHealth(),
    ]);
    renderAnalytics(analytics);
  }

  function wireEvents() {
    $("issueForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await issueToken(false);
      } catch (err) {
        alert(`Issue failed: ${err.message}`);
      }
    });

    $("issueAndVerifyBtn").addEventListener("click", async () => {
      try {
        await issueToken(true);
      } catch (err) {
        alert(`Issue & Verify failed: ${err.message}`);
      }
    });

    $("verifyBtn").addEventListener("click", async () => {
      try {
        await verifyCurrentToken("workbench_verify");
      } catch (err) {
        alert(`Verification request failed: ${err.message}`);
      }
    });

    $("replayTriggerBtn").addEventListener("click", async () => {
      try {
        await verifyCurrentToken("replay_attack_first");
        await verifyCurrentToken("replay_attack_second");
      } catch (err) {
        alert(`Replay test failed: ${err.message}`);
      }
    });

    $("tokenInput").addEventListener("input", updateLiveTokenPreview);

    document.querySelectorAll(".tamper-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        applyTamperAttack(btn.dataset.attack);
      });
    });

    $("auditRefreshBtn").addEventListener("click", () => {
      refreshAuditLogs().catch((err) => alert(err.message));
    });
    $("auditOutcomeFilter").addEventListener("change", () => {
      refreshAuditLogs().catch((err) => alert(err.message));
    });
    $("refreshAllBtn").addEventListener("click", () => {
      refreshTelemetry().catch((err) => alert(err.message));
    });
  }

  async function init() {
    wireEvents();
    await refreshTelemetry();
    try {
      await issueToken(false);
    } catch (_err) {
      // Ignore if initial mint fails offline
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
