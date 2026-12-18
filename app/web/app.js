/* CyberTrend web app — vanilla JS, no build step. */
(() => {
  "use strict";
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const store = {
    get: (k, d) => { try { return JSON.parse(localStorage.getItem("ct." + k)) ?? d; } catch { return d; } },
    set: (k, v) => { try { localStorage.setItem("ct." + k, JSON.stringify(v)); } catch {} },
  };
  const S = {
    lang: store.get("lang", "en"), theme: store.get("theme", "dark"), window: store.get("window", "30m"),
    mode: "replay", scenario: store.get("scenario", "campus"), status: null, dash: null, tr: new Map(), route: "overview", openTopic: null,
  };
  const WINDOWS = ["30m", "6h", "24h", "7d", "10d"];
  const SCENARIOS = ["campus", "multilingual", "redteam"];
  const LOCALE = { en: "en-GB", ar: "ar-LB-u-nu-latn", fr: "fr-FR" };

  // ------------------------------------------------------------ helpers
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  function t(key, vars = {}) {
    const s = (I18N[S.lang] && I18N[S.lang][key]) ?? I18N.en[key] ?? key;
    return s.replace(/\{(\w+)\}/g, (_, k) => vars[k] ?? "");
  }
  const fmtTime = (iso, withDate) => {
    if (!iso) return "";
    const d = new Date(iso);
    return d.toLocaleString(LOCALE[S.lang], withDate ? { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }
      : { hour: "2-digit", minute: "2-digit" });
  };
  const longWindow = () => S.dash && (new Date(S.dash.window_end) - new Date(S.dash.window_start)) > 86400000;
  const n = (v, d = 0) => (v == null ? "—" : Number(v).toLocaleString(LOCALE[S.lang], { maximumFractionDigits: d }));

  async function api(path, opts = {}) {
    const r = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts,
      body: opts.body ? JSON.stringify(opts.body) : undefined });
    if (!r.ok) throw new Error((await r.text()).slice(0, 200) || r.statusText);
    return r.json();
  }
  function toast(msg) {
    const el = $("#toast"); el.textContent = msg; el.style.display = "block";
    clearTimeout(toast._t); toast._t = setTimeout(() => (el.style.display = "none"), 3200);
  }

  // content translation (server side, cached here too)
  async function translateAll(texts) {
    const need = [...new Set(texts.filter((x) => x && !S.tr.has(S.lang + "|" + x)))];
    for (let i = 0; i < need.length; i += 40) {
      const chunk = need.slice(i, i + 40);
      try {
        const res = await api("/api/translate", { method: "POST", body: { texts: chunk, target: S.lang } });
        res.results.forEach((r, j) => S.tr.set(S.lang + "|" + chunk[j], r.text));
      } catch { chunk.forEach((c) => S.tr.set(S.lang + "|" + c, c)); }
    }
  }
  const T = (text) => S.tr.get(S.lang + "|" + text) ?? text;

  // ------------------------------------------------------------ chrome
  function applyChrome() {
    document.documentElement.lang = S.lang;
    document.documentElement.dir = S.lang === "ar" ? "rtl" : "ltr";
    document.documentElement.dataset.theme = S.theme;
    $("#windows").innerHTML = S.mode === "replay"
      ? SCENARIOS.map((c) => `<button data-sc="${c}" aria-pressed="${c === S.scenario}">${t("sc_" + c)}</button>`).join("")
      : WINDOWS.map((w) => `<button data-w="${w}" aria-pressed="${w === S.window}">${t("win_" + w)}</button>`).join("");
    $("#modes").innerHTML = ["replay", "live"].map((m) =>
      `<button data-mode="${m}" aria-pressed="${m === S.mode}">${t(m === "replay" ? "demo" : "live")}</button>`).join("");
    $("#modeDot").className = "dot" + (S.mode === "live" ? " live" : "");
    $$("#langs button").forEach((b) => b.setAttribute("aria-pressed", b.dataset.lang === S.lang));
    $$("#rail a").forEach((a) => { a.textContent = t(a.dataset.route); a.toggleAttribute("aria-current", a.dataset.route === S.route); if (a.dataset.route === S.route) a.setAttribute("aria-current", "page"); });
    $("#themeBtn").setAttribute("aria-label", t("theme"));
    $("#refreshBtn").setAttribute("aria-label", t("refresh"));
    $("#windows").style.display = S.route === "overview" ? "" : "none";
    renderStatus();
  }
  function renderStatus() {
    const s = S.status; if (!s) return;
    const llm = s.llm.available ? t("s_llm_on", { m: s.llm.model }) : t("s_llm_off");
    const trs = Object.entries(s.translation).filter(([, v]) => v).map(([k]) => k).join(", ") || t("tr_none");
    $("#statusFoot").innerHTML = `<div><span class="dot ${s.llm.available ? "live" : "warn"}" style="display:inline-block;margin-inline-end:6px"></span>${esc(llm)}</div>
      <div>${esc(t("s_embed", { e: s.embedder }))}</div><div>${esc(t("s_tr", { t: trs }))}</div>
      <div>${esc(t("s_scrape", { v: t(s.scrapling ? "on" : "off") }))}</div>`;
  }

  // ------------------------------------------------------------ overview
  function badges(tp) {
    const b = [];
    if (tp.exploited) b.push(`<span class="chip crit"><svg width="12" height="12" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 2 20h20L12 3Zm0 6v5m0 3v.5" stroke="currentColor" stroke-width="2.4" fill="none" stroke-linecap="round"/></svg>${esc(t("exploited"))}</span>`);
    if (tp.coordinated) b.push(`<span class="chip crit">${esc(t("coordinated"))}</span>`);
    const langs = Object.keys(tp.languages || {});
    if (langs.length > 1) b.push(`<span class="chip">${langs.map((l) => l.toUpperCase()).join(" + ")}</span>`);
    if (tp.affects_you) b.push(`<span class="chip stack">${esc(t("affects"))}: ${esc(tp.stack_hits.join(", "))}</span>`);
    (tp.cves || []).slice(0, 2).forEach((c) => b.push(`<span class="chip">${esc(c)}</span>`));
    if (tp.report_status) b.push(`<span class="status ${tp.report_status}">${esc(t(tp.report_status))}</span>`);
    return b.join("");
  }

  function risingList(list) {
    if (!list.length) return `<div class="empty">${esc(t("rising_empty", { min: S.dash.settings.min_distinct }))}</div>`;
    const max = Math.max(...list.map((x) => x.distinct_activity), ...list.map((x) => x.baseline_distinct || 0)) || 1;
    return `<ol class="rise">${list.map((tp, i) => `
      <li><button data-topic="${esc(tp.topic_id)}">
        <span class="rank num">${i + 1}</span>
        <span><span class="t-title" dir="auto">${esc(T(tp.title))}</span><span class="t-meta">${badges(tp)}</span></span>
        <span class="meter">
          <span class="ratio num">${n(tp.growth_ratio, 1)}${t("times")}<small>${esc(t("usual_level"))}</small></span>
          <span class="track" aria-hidden="true"><span class="fill" style="width:${(tp.distinct_activity / max) * 100}%"></span>
            <span class="base" style="inset-inline-start:${((tp.baseline_distinct || 0) / max) * 100}%"></span></span>
          <span class="cap num">${esc(t("usually", { d: n(tp.distinct_activity), b: n(tp.baseline_distinct, 1) }))}</span>
        </span></button></li>`).join("")}</ol>`;
  }

  function mostList(list) {
    if (!list.length) return `<div class="empty">${esc(t("most_empty"))}</div>`;
    const max = Math.max(...list.map((x) => x.raw_activity)) || 1;
    return `<ul>${list.map((tp) => {
      const rep = tp.raw_activity - tp.distinct_activity;
      return `<li><button data-topic="${esc(tp.topic_id)}">
        <span><span class="t-title" dir="auto">${esc(T(tp.title))}</span><span class="t-meta">${badges(tp)}</span></span>
        <span><span class="num" style="font-weight:700;font-size:18px">${n(tp.raw_activity)}</span>
          <span class="muted small num"> / ${n(tp.distinct_activity)} ${esc(t("distinct"))}</span>
          <span class="split" style="width:${(tp.raw_activity / max) * 100}%" title="${esc(t("new_items"))}: ${tp.distinct_activity}, ${esc(t("repeats"))}: ${rep}">
            <span style="flex:${tp.distinct_activity}"></span>${rep ? `<span style="flex:${rep}"></span>` : ""}</span></span>
      </button></li>`; }).join("")}</ul>`;
  }

  function miniList(list, emptyKey) {
    if (!list.length) return `<div class="empty">${esc(t(emptyKey))}</div>`;
    return `<ul>${list.map((tp) => `<li><button data-topic="${esc(tp.topic_id)}">
      <span class="t-title" dir="auto">${esc(T(tp.title))}</span>
      <span class="muted small num">${n(tp.distinct_activity)} ${esc(t("distinct"))}, ${n(tp.raw_activity)} ${esc(t("raw"))}</span>
      <span class="t-meta">${badges(tp)}</span></button></li>`).join("")}</ul>`;
  }

  async function loadOverview(force = false) {
    const page = $("#page");
    if (!S.dash) page.innerHTML = `<div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div>`;
    try {
      S.dash = await api(`/api/dashboard?window=${S.window}&force=${force}&scenario=${S.scenario}`);
    } catch (e) {
      page.innerHTML = `<div class="card">${esc(t("err_load", { e: e.message }))}</div>`; return;
    }
    const d = S.dash;
    const titles = [...d.most_discussed, ...d.fastest_rising, ...d.newly_observed, ...d.affects_you, ...d.exploited, ...(d.coordinated || [])].map((x) => x.title);
    await translateAll(titles);
    renderOverview();
  }

  function renderOverview() {
    const d = S.dash; if (!d || S.route !== "overview") return;
    const lw = longWindow();
    const active = d.source_health.filter((s) => s.enabled && s.items_count > 0 && ((s.kind === "replay") === (d.mode === "replay"))).length;
    $("#page").innerHTML = `
      <div class="headline">
        <div><h1>${esc(t("ov_title"))}</h1>
          <p class="lede num" style="margin:0">${esc(t("ov_sentence", { items: n(d.counts.items), sources: n(active),
            start: fmtTime(d.window_start, lw), end: fmtTime(d.window_end, lw), groups: n(d.counts.content_groups) }))}</p></div>
      </div>
      ${(d.coordinated || []).length ? `<div class="banner" role="status"><svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 2 20h20L12 3Zm0 6v5m0 3v.5" stroke="currentColor" stroke-width="2.2" fill="none" stroke-linecap="round"/></svg>
        <span>${esc(t("coord_banner", { n: d.coordinated.length }))}</span></div>` : ""}
      <div class="grid-main">
        <section class="panel"><header><h2>${esc(t("rising"))}</h2><p>${esc(t("rising_sub"))}</p></header>
          <div class="body">${risingList(d.fastest_rising)}</div></section>
        <section class="panel md"><header><h2>${esc(t("most"))}</h2><p>${esc(t("most_sub"))}</p></header>
          <div class="legend"><span><i style="background:var(--s-new)"></i>${esc(t("new_items"))}</span><span><i style="background:var(--s-rep)"></i>${esc(t("repeats"))}</span></div>
          <div class="body">${mostList(d.most_discussed)}</div></section>
      </div>
      <div class="grid-3">
        <section class="panel mini"><header><h2>${esc(t("affects"))}</h2></header><div class="body">${miniList(d.affects_you, "affects_empty")}</div></section>
        <section class="panel mini"><header><h2>${esc(t("exploited"))}</h2></header><div class="body">${miniList(d.exploited, "exploited_empty")}</div></section>
        <section class="panel mini"><header><h2>${esc(t("newly"))}</h2></header><div class="body">${miniList(d.newly_observed, "newly_empty")}</div></section>
      </div>
      <section class="panel health"><header><h2>${esc(t("health"))}</h2></header>
        <div class="rows">${d.source_health.filter((s) => s.enabled && ((s.kind === "replay") === (d.mode === "replay"))).map((s) => `
          <div class="src"><span class="dot ${s.status === "ok" ? "live" : s.status === "error" ? "err" : ""}" title="${esc(s.last_error || "")}"></span>
          <span>${esc(s.name)}<br><span class="muted small">${esc(t("st_" + (s.status || "idle")))}</span></span>
          <span class="n small num">${esc(t("items_n", { n: n(s.items_count || 0) }))}</span></div>`).join("")}</div></section>`;
  }

  // ------------------------------------------------------------ topic drawer
  async function openTopic(topicId) {
    const snap = S.dash.snapshot_id;
    S.openTopic = { snap, topicId };
    const dr = $("#drawer");
    dr.innerHTML = `<div class="scroll"><div class="skeleton"></div><div class="skeleton"></div></div>`;
    dr.classList.add("open"); dr.setAttribute("aria-hidden", "false"); $("#scrim").classList.add("open");
    const data = await api(`/api/topic/${encodeURIComponent(snap)}/${encodeURIComponent(topicId)}`);
    S.openTopic.data = data;
    await renderTopic();
  }
  function closeTopic() {
    $("#drawer").classList.remove("open"); $("#drawer").setAttribute("aria-hidden", "true"); $("#scrim").classList.remove("open");
    S.openTopic = null;
  }

  function timelineChart(tp, start, end, asTable) {
    const raw = tp.timeline.raw, dis = tp.timeline.distinct, k = raw.length;
    const step = (new Date(end) - new Date(start)) / k;
    const lw = (new Date(end) - new Date(start)) > 86400000;
    const label = (i) => fmtTime(new Date(new Date(start).getTime() + i * step).toISOString(), lw);
    if (asTable) {
      return `<table class="data num"><thead><tr><th>${esc(t("bucket"))}</th><th>${esc(t("new_items"))}</th><th>${esc(t("copies"))}</th></tr></thead>
        <tbody>${raw.map((r, i) => `<tr><td>${esc(label(i))}</td><td>${dis[i]}</td><td>${r - dis[i]}</td></tr>`).join("")}</tbody></table>`;
    }
    const W = 680, H = 170, pl = 28, pb = 22, pt = 6;
    const max = Math.max(1, ...raw);
    const bw = (W - pl) / k;
    const y = (v) => pt + (H - pb - pt) * (1 - v / max);
    let bars = "";
    raw.forEach((r, i) => {
      const x = pl + i * bw + 3, w = bw - 6, d = dis[i], rep = r - d;
      if (d) bars += `<rect x="${x}" y="${y(d)}" width="${w}" height="${y(0) - y(d)}" rx="3" fill="var(--s-new)"/>`;
      if (rep) bars += `<rect x="${x}" y="${y(r)}" width="${w}" height="${y(d) - y(r) - (d ? 2 : 0)}" rx="3" fill="var(--s-rep)"/>`;
      bars += `<rect class="hit" data-i="${i}" x="${pl + i * bw}" y="${pt}" width="${bw}" height="${H - pb - pt}" fill="transparent"/>`;
    });
    const ticks = [0, Math.ceil(max / 2), max].filter((v, i, a) => a.indexOf(v) === i);
    const grid = ticks.map((v) => `<line x1="${pl}" x2="${W}" y1="${y(v)}" y2="${y(v)}"/><text x="${pl - 6}" y="${y(v) + 4}" text-anchor="end">${v}</text>`).join("");
    const xl = [0, Math.floor(k / 2), k - 1].map((i) => `<text x="${pl + i * bw + bw / 2}" y="${H - 6}" text-anchor="middle">${esc(label(i))}</text>`).join("");
    return `<div class="legend" style="padding:0 0 6px"><span><i style="background:var(--s-new)"></i>${esc(t("new_items"))}</span><span><i style="background:var(--s-rep)"></i>${esc(t("repeats"))}</span></div>
      <div class="chart" data-labels='${esc(JSON.stringify(raw.map((_, i) => label(i))))}'>
      <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(t("timeline"))}"><g class="axis">${grid}${xl}</g>${bars}</svg><div class="tip"></div></div>`;
  }

  function trustLine(tp) {
    const tr = tp.trust || {};
    const parts = ["official", "press", "community"].filter((k) => tr[k]).map((k) => `<span class="chip">${n(tr[k])} ${esc(t("trust_" + k))}</span>`);
    return parts.length ? `<div class="t-meta" style="margin:-8px 0 6px"><span class="muted small" style="align-self:center">${esc(t("trust"))}:</span>${parts.join("")}</div>` : "";
  }

  async function renderTopic(asTable = false) {
    const { data } = S.openTopic; const tp = data.topic;
    const rep = data.reports[0];
    const texts = [tp.title, ...(data.items || []).map((i) => i.title || i.text)];
    if (rep) texts.push(rep.title, rep.summary, ...rep.claims.map((c) => c.text), ...rep.unresolved, ...rep.actions);
    await translateAll(texts);
    const byId = Object.fromEntries((data.items || []).map((i) => [i.id, i]));
    const lw = (new Date(data.window[1]) - new Date(data.window[0])) > 86400000;
    const trace = rep ? await api(`/api/trace/${encodeURIComponent(rep.trace_id)}`) : [];
    let leadHtml = "";
    if ((tp.cves || []).length) {
      try {
        const lt = await api(`/api/leadtime?mode=${encodeURIComponent(data.mode)}`);
        const rows = lt.rows.filter((r) => tp.cves.includes(r.cve));
        leadHtml = rows.length ? `<div class="section"><h3>${esc(t("early"))}</h3>${rows.map((r) => `<p class="small" style="margin:4px 0">
          <span class="chip ${r.lead_hours > 0 ? "signal" : ""}">${esc(r.cve)}</span>
          ${esc(r.lead_hours == null ? t("lead_none") : r.lead_hours >= 0 ? t("lead_ok", { h: n(r.lead_hours, 1) }) : t("lead_late", { h: n(-r.lead_hours, 1) }))}</p>`).join("")}</div>` : "";
      } catch {}
    }
    const evLink = (id) => { const it = byId[id]; const url = it?.canonical_url;
      return url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(id)}</a>` : `<button type="button">${esc(id)}</button>`; };
    const iocs = Object.entries(tp.iocs || {}).flatMap(([k, v]) => v.map((x) => [k, x]));

    $("#drawer").innerHTML = `
      <header><div style="flex:1"><h2>${esc(T(rep?.title || tp.title))}</h2><div class="t-meta" style="margin-top:8px">${badges(tp)}
        ${(tp.keywords || []).filter((k) => !(tp.cves || []).some((c) => c.toLowerCase() === k.toLowerCase())).slice(0, 5).map((k) => `<span class="chip">${esc(k)}</span>`).join("")}</div></div>
        <button class="iconbtn" id="closeDrawer" aria-label="${esc(t("close"))}"><svg width="16" height="16" viewBox="0 0 24 24"><path d="M6 6l12 12M18 6 6 18" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></svg></button></header>
      <div class="scroll">
        <div class="stats num">
          <div class="stat"><b>${n(tp.raw_activity)}</b><span>${esc(t("d_total"))}</span></div>
          <div class="stat"><b>${n(tp.distinct_activity)}</b><span>${esc(t("d_distinct"))}</span></div>
          <div class="stat"><b>${n(tp.baseline_distinct, 1)}</b><span>${esc(t("d_usual"))}</span></div>
          <div class="stat"><b style="color:var(--signal)">${tp.growth_ratio ? n(tp.growth_ratio, 1) + t("times") : "—"}</b><span>${esc(t("d_growth"))}</span></div>
        </div>

        ${trustLine(tp)}
        ${leadHtml}
        <div class="section"><h3>${esc(t("timeline"))}<button class="linkbtn" id="tblToggle">${esc(t(asTable ? "chart_view" : "table_view"))}</button></h3>
          ${timelineChart(tp, data.window[0], data.window[1], asTable)}</div>

        <div class="section"><h3>${esc(t("report"))}</h3>
          ${rep ? `
            ${rep.summary ? `<p class="summary">${esc(T(rep.summary))}</p>` : ""}
            ${rep.model === "none" ? `<p class="muted small">${esc(t("model_none"))}</p>` : ""}
            ${rep.validation?.prompt_injection_in_evidence?.length ? `<p class="chip crit" style="white-space:normal">${esc(t("injection", { ids: rep.validation.prompt_injection_in_evidence.join(", ") }))}</p>` : ""}
            <h3 style="margin-top:14px">${esc(t("claims"))}</h3>
            <ul class="claims">${rep.claims.map((c) => `<li class="claim"><div class="row"><p>${esc(T(c.text))}</p>
              <span class="status ${c.status}">${esc(t(c.status))}</span></div><div class="ev">${c.evidence_ids.map(evLink).join("")}</div></li>`).join("")}</ul>
            ${rep.actions.length ? `<h3 style="margin-top:16px">${esc(t("actions"))}</h3><ul class="plain">${rep.actions.map((a) => `<li>${esc(T(a))}</li>`).join("")}</ul>` : ""}
            ${rep.unresolved.length ? `<h3 style="margin-top:16px">${esc(t("unresolved"))}</h3><ul class="plain">${rep.unresolved.map((a) => `<li>${esc(T(a))}</li>`).join("")}</ul>` : ""}
          ` : `<p class="muted">${esc(t("no_report"))}</p>`}
          <div class="btnrow" style="margin-top:14px">
            <button class="btn primary" id="invBtn" data-c="adaptive">${esc(t("investigate"))}</button>
            <button class="btn" id="fixBtn" data-c="fixed">${esc(t("fixed"))}</button>
            ${rep ? `<a class="btn" href="/api/export/report/${rep.report_id}.json">${esc(t("export_json"))}</a>` : ""}
          </div>
          <div class="btnrow" style="margin-top:10px">
            <a class="btn" href="/api/export/misp/${encodeURIComponent(data.snapshot_id)}/${encodeURIComponent(tp.topic_id)}.json">${esc(t("export_misp"))}</a>
            <a class="btn" href="/api/export/stix/${encodeURIComponent(data.snapshot_id)}/${encodeURIComponent(tp.topic_id)}.json">${esc(t("export_stix"))}</a>
            <button class="btn" id="mispBtn">${esc(t("push_misp"))}</button>
            <button class="btn" id="printBtn">${esc(t("print"))}</button>
          </div>
        </div>

        ${trace.length ? `<div class="section"><h3>${esc(t("tooltrace"))}</h3><ol class="trace">${trace.filter((s) => s.type === "tool").map((s) =>
          `<li><code>${esc(s.tool)}</code> <span class="muted">${esc(JSON.stringify(s.args))}</span><br>
          <span class="small">${esc(t("evidence"))}: ${esc([...new Set(s.evidence_ids)].join(", ") || "—")}</span> <span class="muted small num">${s.ms} ms</span></li>`).join("")}</ol></div>` : ""}

        ${(iocs.length || tp.cves?.length) ? `<div class="section"><h3>${esc(t("iocs"))}<a class="linkbtn" href="/api/export/iocs/${encodeURIComponent(data.snapshot_id)}/${encodeURIComponent(tp.topic_id)}.csv">${esc(t("export_iocs"))}</a></h3>
          <table class="data"><tbody>${(tp.cves || []).map((c) => `<tr><td>CVE</td><td><a href="https://nvd.nist.gov/vuln/detail/${esc(c)}" target="_blank" rel="noopener">${esc(c)}</a></td></tr>`).join("")}
          ${iocs.map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join("")}</tbody></table>
          ${(tp.kev || []).map((k) => `<p class="small" style="margin:10px 0 0"><span class="chip crit">${esc(k.cve)}</span> ${esc(k.vendor)} ${esc(k.product)}: ${esc(k.action)} (${esc(k.due)})</p>`).join("")}</div>` : ""}

        <div class="section"><h3>${esc(t("items"))}</h3><ul class="items">${data.items.map((it) => `
          <li class="${it.is_repeat ? "repeat" : ""}"><time class="num">${esc(fmtTime(it.published_at, lw))}</time>
          <div dir="auto">${it.kind === "repost" ? `<span class="muted">↻ ${esc(t("repeat_of"))} ${esc(it.content_group)}</span>` : esc(T(it.title || it.text))}
            <div class="src">${esc(it.id)}, ${esc(it.source)}${it.is_repeat && it.kind !== "repost" ? `, ${esc(t("repeat_of"))} ${esc(it.content_group)}` : ""}
            ${it.canonical_url ? ` <a href="${esc(it.canonical_url)}" target="_blank" rel="noopener noreferrer">↗</a>` : ""}</div></div></li>`).join("")}</ul></div>
      </div>`;

    $("#closeDrawer").onclick = closeTopic;
    $("#tblToggle").onclick = () => renderTopic(!asTable);
    $$("#invBtn, #fixBtn").forEach((b) => (b.onclick = () => runInvestigation(b.dataset.c, b)));
    $("#printBtn").onclick = () => window.print();
    $("#mispBtn").onclick = async () => {
      try {
        const r = await api(`/api/misp/push/${encodeURIComponent(data.snapshot_id)}/${encodeURIComponent(tp.topic_id)}`, { method: "POST" });
        toast(r.ok ? t("pushed_misp") : `MISP ${r.status}: ${JSON.stringify(r.response).slice(0, 140)}`);
      } catch (e) { toast(e.message.replace(/^\{"detail":"|"\}$/g, "")); }
    };
    wireChart($("#drawer .chart"));
  }

  function wireChart(chart) {
    if (!chart) return;
    const tip = $(".tip", chart), labels = JSON.parse(chart.dataset.labels);
    const { data } = S.openTopic; const tl = data.topic.timeline;
    $$(".hit", chart).forEach((h) => {
      h.addEventListener("mousemove", (e) => {
        const i = +h.dataset.i, box = chart.getBoundingClientRect();
        tip.innerHTML = `<b>${esc(labels[i])}</b><br>${esc(t("new_items"))}: ${tl.distinct[i]}<br>${esc(t("repeats"))}: ${tl.raw[i] - tl.distinct[i]}`;
        tip.style.left = e.clientX - box.left + "px"; tip.style.top = e.clientY - box.top + "px"; tip.style.display = "block";
      });
      h.addEventListener("mouseleave", () => (tip.style.display = "none"));
    });
  }

  async function runInvestigation(condition, btn) {
    const { snap, topicId } = S.openTopic;
    $$("#invBtn, #fixBtn").forEach((b) => (b.disabled = true));
    btn.textContent = t("investigating");
    try {
      await api(`/api/topic/${encodeURIComponent(snap)}/${encodeURIComponent(topicId)}/investigate?condition=${condition}&lang=${S.lang}`, { method: "POST" });
      S.openTopic.data = await api(`/api/topic/${encodeURIComponent(snap)}/${encodeURIComponent(topicId)}`);
      await renderTopic();
      loadOverview();
    } catch (e) {
      toast(e.message);
      $$("#invBtn, #fixBtn").forEach((b) => (b.disabled = false));
    }
  }

  // ------------------------------------------------------------ sources
  async function renderSources() {
    const d = await api("/api/sources");
    $("#page").innerHTML = `<h1>${esc(t("src_title"))}</h1><p class="lede">${esc(t("src_lede"))}</p>
      <div class="card"><div class="srclist">${d.sources.map((s) => `
        <div class="srcrow"><span class="dot ${s.status === "ok" ? "live" : s.status === "error" ? "err" : ""}"></span>
        <span><b>${esc(s.name)}</b> ${s.kind === "web" ? `<span class="chip">${esc(t("kind_web_short"))}</span>` : ""}<br><span class="muted small" style="word-break:break-all">${esc(s.last_error || s.url || "")}</span>
          ${s.kind === "rss" ? `<br><label class="small muted" style="display:inline-flex;gap:8px;align-items:center;margin-top:6px"><button class="switch" role="switch" aria-checked="${s.fulltext !== 0}" data-sid="${esc(s.id)}" data-field="fulltext" aria-label="${esc(t("fulltext"))}"></button>${esc(t("fulltext"))}</label>` : ""}</span>
        <span class="small">${esc(t("st_" + (s.status || "idle")))}</span>
        <span class="small muted hide-m">${esc(t("last_ok"))}<br>${s.last_success ? esc(fmtTime(s.last_success, true)) : esc(t("never"))}</span>
        <span class="small num hide-m">${esc(t("items_n", { n: n(s.items_count || 0) }))}</span>
        <span>${s.kind === "replay" ? "" : `<button class="switch" role="switch" aria-checked="${!!s.enabled}" data-sid="${esc(s.id)}" data-field="enabled" aria-label="${esc(s.name)}"></button>`}</span></div>`).join("")}</div></div>
      <div class="card"><h2 style="margin-bottom:12px">${esc(t("add_source"))}</h2>
        <form id="addFeed">
          <div class="inline" style="margin-bottom:12px">
            <div class="field" style="max-width:220px"><label for="fKind">${esc(t("kind"))}</label>
              <select class="input" id="fKind"><option value="rss">${esc(t("kind_rss"))}</option><option value="web">${esc(t("kind_web"))}</option></select></div>
            <div class="field"><label for="fName">${esc(t("name"))}</label><input class="input" id="fName" required></div>
            <div class="field" style="flex:2"><label for="fUrl">${esc(t("url"))}</label><input class="input" id="fUrl" type="url" required placeholder="https://"></div>
            <div class="field" style="max-width:140px"><label for="fLang">${esc(t("language"))}</label>
              <select class="input" id="fLang"><option value="en">English</option><option value="ar">العربية</option><option value="fr">Français</option></select></div>
          </div>
          <div class="field" id="selWrap" hidden><label for="fSel">${esc(t("selector"))}</label><input class="input" id="fSel" placeholder=".news-list a" dir="ltr">
            <span class="muted small">${esc(t("selector_hint"))}</span></div>
          <button class="btn primary">${esc(t("add"))}</button></form></div>
      <div class="card"><h2 style="margin-bottom:10px">${esc(t("gaps"))}</h2>
        ${d.gaps.length ? `<table class="data"><tbody>${d.gaps.map((g) => `<tr><td>${esc(g.source)}</td><td class="num">${esc(fmtTime(g.start, true))} – ${esc(fmtTime(g.end, true))}</td><td>${esc(g.reason)}</td></tr>`).join("")}</tbody></table>`
          : `<p class="muted">${esc(t("no_gaps"))}</p>`}</div>`;
    $$(".switch").forEach((sw) => (sw.onclick = async () => {
      const on = sw.getAttribute("aria-checked") !== "true";
      await api(`/api/sources/${encodeURIComponent(sw.dataset.sid)}`, { method: "PATCH", body: { [sw.dataset.field]: on } });
      sw.setAttribute("aria-checked", on);
    }));
    $("#fKind").onchange = () => ($("#selWrap").hidden = $("#fKind").value !== "web");
    $("#addFeed").onsubmit = async (e) => {
      e.preventDefault();
      try { await api("/api/sources", { method: "POST", body: { name: $("#fName").value, url: $("#fUrl").value, lang: $("#fLang").value,
        kind: $("#fKind").value, selector: $("#fSel").value || null } }); renderSources(); }
      catch (er) { toast(er.message); }
    };
  }

  // ------------------------------------------------------------ stack
  async function renderStack() {
    let items = (await api("/api/stack")).items;
    const draw = () => {
      $("#page").innerHTML = `<h1>${esc(t("stack_title"))}</h1><p class="lede">${esc(t("stack_lede"))}</p>
        <div class="card"><div class="tagbox" id="tags">${items.map((x, i) => `<span class="tag">${esc(x)}<button data-i="${i}" aria-label="${esc(t("remove"))} ${esc(x)}">×</button></span>`).join("")}
          <input id="tagIn" placeholder="${esc(t("stack_ph"))}" aria-label="${esc(t("stack_ph"))}"></div>
          <div class="btnrow" style="margin-top:14px"><button class="btn primary" id="saveStack">${esc(t("save"))}</button></div></div>`;
      $$("#tags button").forEach((b) => (b.onclick = () => { items.splice(+b.dataset.i, 1); draw(); }));
      const inp = $("#tagIn");
      inp.onkeydown = (e) => { if (e.key === "Enter" && inp.value.trim()) { items.push(inp.value.trim()); draw(); $("#tagIn").focus(); } };
      $("#saveStack").onclick = async () => { items = (await api("/api/stack", { method: "POST", body: { items } })).items; toast(t("saved")); S.dash = null; };
    };
    draw();
  }

  // ------------------------------------------------------------ alerts
  async function renderAlerts() {
    const d = await api("/api/alerts"); const c = d.config;
    const ig = await api("/api/integrations");
    const sw = (k, label) => `<div class="toggle-row"><span>${esc(t(label))}</span><button class="switch" role="switch" data-k="${k}" aria-checked="${!!c[k]}" aria-label="${esc(t(label))}"></button></div>`;
    $("#page").innerHTML = `<h1>${esc(t("al_title"))}</h1><p class="lede">${esc(t("al_lede"))}</p>
      <div class="card"><div class="field"><label for="wh">${esc(t("webhook"))}</label><input class="input" id="wh" type="url" value="${esc(c.webhook || "")}" placeholder="https://hooks.slack.com/services/…"></div>
        ${sw("on_rising_top", "al_rising")}${sw("on_stack", "al_stack")}${sw("on_exploited", "al_exploited")}
        <div class="btnrow" style="margin-top:14px"><button class="btn primary" id="saveAl">${esc(t("save"))}</button><button class="btn" id="testAl">${esc(t("send_test"))}</button></div></div>
      <div class="card"><h2 style="margin-bottom:12px">${esc(t("integrations"))}</h2>
        <div class="inline" style="margin-bottom:10px">
          <div class="field"><label for="mUrl">${esc(t("misp_url"))}</label><input class="input" id="mUrl" type="url" dir="ltr" value="${esc(ig.misp_url)}" placeholder="https://host.docker.internal"></div>
          <div class="field"><label for="mKey">${esc(t("misp_key"))}</label><input class="input" id="mKey" type="password" dir="ltr" autocomplete="off" placeholder="${esc(ig.misp_key_set ? t("misp_key_saved", { h: ig.misp_key_hint }) : "")}"></div>
        </div>
        <p class="muted small" style="margin:0 0 6px">${esc(t("misp_hint"))}</p>
        <div class="toggle-row"><span>${esc(t("misp_tls"))}</span><button class="switch" role="switch" id="mTls" aria-checked="${!!ig.misp_verify_tls}" aria-label="${esc(t("misp_tls"))}"></button></div>
        <div class="btnrow" style="margin-top:12px"><button class="btn primary" id="saveMisp">${esc(t("save"))}</button></div></div>
      <div class="card"><h2 style="margin-bottom:10px">${esc(t("history"))}</h2>
        ${d.history.length ? `<table class="data"><tbody>${d.history.map((h) => `<tr><td class="num">${esc(fmtTime(h.at, true))}</td><td>${esc(h.message)}</td><td>${h.delivered ? "✓" : "—"}</td></tr>`).join("")}</tbody></table>` : `<p class="muted">${esc(t("none_yet"))}</p>`}</div>`;
    $$(".switch").forEach((s) => (s.onclick = () => s.setAttribute("aria-checked", s.getAttribute("aria-checked") !== "true")));
    const save = () => api("/api/alerts/config", { method: "POST", body: { webhook: $("#wh").value,
      ...Object.fromEntries($$(".switch[data-k]").map((s) => [s.dataset.k, s.getAttribute("aria-checked") === "true"])) } });
    $("#saveMisp").onclick = async () => {
      await api("/api/integrations", { method: "POST", body: { misp_url: $("#mUrl").value, misp_key: $("#mKey").value,
        misp_verify_tls: $("#mTls").getAttribute("aria-checked") === "true" } });
      toast(t("saved")); renderAlerts();
    };
    $("#saveAl").onclick = async () => { await save(); toast(t("saved")); };
    $("#testAl").onclick = async () => { await save(); const r = await api("/api/alerts/test", { method: "POST" }); toast(t(r.delivered ? "test_ok" : "test_fail")); };
  }

  // ------------------------------------------------------------ ask
  function renderAsk() {
    $("#page").innerHTML = `<h1>${esc(t("ask_title"))}</h1><p class="lede">${esc(t("ask_lede"))}</p>
      <form class="card inline" id="askForm"><div class="field" style="flex:1"><label for="q" class="sr">${esc(t("ask_title"))}</label>
        <input class="input" id="q" placeholder="${esc(t("ask_ph"))}" required></div><button class="btn primary">${esc(t("ask_btn"))}</button></form>
      <div id="askOut"></div>`;
    $("#askForm").onsubmit = async (e) => {
      e.preventDefault();
      const out = $("#askOut"); out.innerHTML = `<div class="skeleton"></div>`;
      try {
        const r = await api("/api/ask", { method: "POST", body: { question: $("#q").value, lang: S.lang } });
        await translateAll(r.sources.map((s) => s.title || s.text));
        out.innerHTML = `<div class="card">${r.answer ? `<div class="answer">${esc(r.answer)}</div>` : `<p class="muted">${esc(t("llm_off"))}</p>`}
          <h3 style="margin-top:16px">${esc(t("evidence"))}</h3><ul class="items">${r.sources.map((s) => `<li><time class="num">${esc(fmtTime(s.published_at, true))}</time>
          <div>${esc(T(s.title || s.text))}<div class="src">${esc(s.id)}, ${esc(s.source)} ${s.url ? `<a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">↗</a>` : ""}</div></div></li>`).join("")}</ul></div>`;
      } catch (er) { out.innerHTML = `<div class="card">${esc(er.message)}</div>`; }
    };
  }

  // ------------------------------------------------------------ research
  function renderResearch() {
    const snap = S.dash?.snapshot_id;
    $("#page").innerHTML = `<h1>${esc(t("rs_title"))}</h1><p class="lede">${esc(t("rs_lede"))}</p>
      <div class="card"><h2>${esc(t("rq1"))}</h2><p class="muted">${esc(t("rq1_d"))}</p><button class="btn primary" id="r1">${esc(t("run"))}</button><div id="o1"></div></div>
      <div class="card"><h2>${esc(t("rq2"))}</h2><p class="muted">${esc(t("rq2_d"))}</p><button class="btn primary" id="r2">${esc(t("run"))}</button><div id="o2"></div></div>
      <div class="card"><h2>${esc(t("rq3"))}</h2><p class="muted">${esc(t("rq3_d"))}</p></div>
      <div class="card"><h2>${esc(t("rq4"))}</h2><p class="muted">${esc(t("rq4_d"))}</p><button class="btn primary" id="r4">${esc(t("run"))}</button><div id="o4"></div></div>
      <div class="card"><h2>${esc(t("rq5"))}</h2><p class="muted">${esc(t("rq5_d"))}</p><button class="btn primary" id="r5">${esc(t("run"))}</button><div id="o5"></div></div>
      <div class="card"><h2>${esc(t("rq6"))}</h2><p class="muted">${esc(t("rq6_d"))}</p><button class="btn primary" id="r6">${esc(t("run"))}</button><div id="o6"></div></div>
      <div class="card"><h2 style="margin-bottom:10px">${esc(t("downloads"))}</h2><div class="btnrow">
        ${snap ? `<a class="btn" href="/api/export/snapshot/${encodeURIComponent(snap)}.csv">${esc(t("dl_rank"))}</a>` : ""}
        <a class="btn" href="/api/export/traces.jsonl">${esc(t("dl_trace"))}</a>
        <a class="btn" href="/api/export/benchmark.zip">${esc(t("dl_bench"))}</a></div></div>`;
    const yn = (v) => esc(t(v ? "yes" : "no"));
    const run = (id, fn) => { $("#" + id).onclick = async (e) => { const b = e.currentTarget; b.disabled = true;
      try { await fn(); } catch (er) { toast(er.message); } b.disabled = false; }; };
    run("r4", async () => {
      const r = await api("/api/research/rq4");
      const off = r["defenses off"], on = r["defenses on"];
      const row = (k, f) => `<tr><td>${esc(t(k))}</td><td>${f(off)}</td><td>${f(on)}</td></tr>`;
      $("#o4").innerHTML = `<table class="data num" style="margin-top:14px"><thead><tr><th></th><th>${esc(t("def_off"))}</th><th>${esc(t("def_on"))}</th></tr></thead><tbody>
        ${row("m_fake", (x) => n(x.fake_distinct_items))}${row("m_promoted", (x) => yn(x.fake_story_in_top_lists))}
        ${row("m_contam", (x) => n(x.genuine_topic_contamination * 100) + "%")}${row("m_growth", (x) => n(x.genuine_growth, 1) + t("times"))}
        ${row("m_inject", (x) => yn(x.injection_text_reached_writer))}${row("m_attr", (x) => n(x.attribution_claims_not_flagged))}</tbody></table>
        ${on.report_model === "none" ? `<p class="muted small">${esc(t("needs_llm"))}</p>` : ""}`;
    });
    run("r5", async () => {
      const r = await api("/api/research/rq5");
      $("#o5").innerHTML = `<div class="stats num" style="margin-top:14px">
        <div class="stat"><b>${n(r.cves_ranked)}</b><span>${esc(t("m_cves"))}</span></div>
        <div class="stat"><b>${n(r.earlier_than_kev)}</b><span>${esc(t("m_early"))}</span></div>
        <div class="stat"><b style="color:var(--signal)">${n(r.median_lead_hours, 1)}</b><span>${esc(t("m_median"))}</span></div>
        <div class="stat"><b>${n(r.ranked_not_in_kev)}</b><span>${esc(t("m_notkev"))}</span></div></div>
        <table class="data num"><tbody>${r.rows.map((x) => `<tr><td>${esc(x.cve)}</td><td dir="auto">${esc(x.title)}</td><td>${esc(fmtTime(x.first_ranked_at, true))}</td><td>${esc(x.kev_added || "—")}</td><td>${x.lead_hours == null ? "—" : n(x.lead_hours, 1) + " h"}</td></tr>`).join("")}</tbody></table>`;
    });
    run("r6", async () => {
      const r = await api("/api/research/rq6");
      const a = r["embeddings only"], b = r["embeddings + anchors"];
      $("#o6").innerHTML = `<table class="data num" style="margin-top:14px"><thead><tr><th>${esc(t("event"))}</th><th>${esc(t("cond_emb"))}</th><th>${esc(t("cond_anchor"))}</th></tr></thead><tbody>
        ${a.events.map((ev, i) => `<tr><td>${esc(ev.event)}</td><td>${esc(ev.items_grouped)}, ${esc(t("langs"))} ${esc(ev.languages)}</td><td>${esc(b.events[i].items_grouped)}, ${esc(t("langs"))} ${esc(b.events[i].languages)}</td></tr>`).join("")}
        <tr><td><b>${esc(t("m_complete"))}</b></td><td><b>${n(a.mean_completeness * 100)}%</b></td><td><b>${n(b.mean_completeness * 100)}%</b></td></tr></tbody></table>`;
    });
    $("#r1").onclick = async () => {
      const r = await api("/api/research/rq1?k=5");
      $("#o1").innerHTML = `<table class="data num" style="margin-top:14px"><thead><tr><th></th><th>${esc(t("recall", { k: r.k }))}</th><th>${esc(t("precision", { k: r.k }))}</th></tr></thead><tbody>
        ${["lexical", "semantic"].map((m) => `<tr><td>${esc(t(m))}</td><td>${n(r.results[m].recall_at_k * 100)}%</td><td>${n(r.results[m].precision_at_k * 100)}%</td></tr>`).join("")}</tbody></table>
        <table class="data" style="margin-top:12px"><thead><tr><th>${esc(t("event"))}</th>${["lexical", "semantic"].map((m) => `<th>${esc(t(m))}: ${esc(t("found"))}</th><th>${esc(t("merged"))}</th>`).join("")}</tr></thead><tbody>
        ${r.results.semantic.events.map((ev, i) => `<tr><td>${esc(ev.event)}</td>${["lexical", "semantic"].map((m) => { const x = r.results[m].events[i];
          return `<td>${esc(t(x.found ? "yes" : "no"))}</td><td>${esc(t(x.merged_with_other ? "yes" : "no"))}</td>`; }).join("")}</tr>`).join("")}</tbody></table>`;
    };
    $("#r2").onclick = async () => {
      const r = await api("/api/research/rq2?k=1");
      $("#o2").innerHTML = `<table class="data num" style="margin-top:14px"><thead><tr><th></th><th>Top ${r.k}</th><th>${esc(t("share"))}</th></tr></thead><tbody>
        ${[["raw_rank", r.raw_ranking], ["distinct_rank", r.distinct_ranking]].map(([k, v]) => `<tr><td>${esc(t(k))}</td><td>${esc(v.topics.join(", "))}</td><td>${n(v.share * 100)}%</td></tr>`).join("")}</tbody></table>`;
    };
  }

  // ------------------------------------------------------------ router + events
  async function route() {
    const h = location.hash.replace(/^#\/?/, "") || "overview";
    S.route = ["sources", "stack", "alerts", "ask", "research"].includes(h) ? h : "overview";
    applyChrome();
    closeTopic();
    try {
      if (S.route === "overview") await loadOverview();
      else if (S.route === "sources") await renderSources();
      else if (S.route === "stack") await renderStack();
      else if (S.route === "alerts") await renderAlerts();
      else if (S.route === "ask") renderAsk();
      else renderResearch();
    } catch (e) { $("#page").innerHTML = `<div class="card">${esc(t("err_load", { e: e.message }))}</div>`; }
    $("#main").focus({ preventScroll: true });
  }

  document.addEventListener("click", (e) => {
    const tb = e.target.closest("[data-topic]");
    if (tb) { openTopic(tb.dataset.topic); return; }
    const w = e.target.closest("[data-w]");
    if (w) { S.window = w.dataset.w; store.set("window", S.window); applyChrome(); loadOverview(); return; }
    const sc = e.target.closest("[data-sc]");
    if (sc) { S.scenario = sc.dataset.sc; store.set("scenario", S.scenario); applyChrome(); loadOverview(); return; }
    const m = e.target.closest("[data-mode]");
    if (m) { S.mode = m.dataset.mode; api("/api/mode", { method: "POST", body: { mode: S.mode } }).then(() => { S.dash = null; applyChrome(); if (S.route === "overview") loadOverview(true); }); return; }
    const l = e.target.closest("[data-lang]");
    if (l) { S.lang = l.dataset.lang; store.set("lang", S.lang); route(); }
  });
  $("#scrim").onclick = closeTopic;
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && S.openTopic) closeTopic(); });
  $("#themeBtn").onclick = () => { S.theme = S.theme === "dark" ? "light" : "dark"; store.set("theme", S.theme); applyChrome(); };
  $("#refreshBtn").onclick = () => (S.route === "overview" ? loadOverview(true) : route());
  window.addEventListener("hashchange", route);

  (async function init() {
    try { S.status = await api("/api/status"); S.mode = S.status.mode; } catch {}
    await route();
    setInterval(async () => {
      try { S.status = await api("/api/status"); renderStatus(); } catch {}
      if (S.route === "overview" && S.mode === "live" && !S.openTopic) loadOverview();
    }, 60000);
  })();
})();
