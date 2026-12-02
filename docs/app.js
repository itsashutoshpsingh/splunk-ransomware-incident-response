"use strict";
(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const el = (tag, attrs = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === "class") n.className = v;
      else if (k === "html") n.innerHTML = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    }
    for (const k of kids.flat()) if (k != null) n.append(k.nodeType ? k : document.createTextNode(String(k)));
    return n;
  };
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

  // Light hand-rolled highlighter. Each rule: [css class, regex source without capturing groups].
  const LANGS = {
    spl: [
      ["str", String.raw`"(?:\\.|[^"\\])*"`],
      ["kw", String.raw`(?<=\|\s*)(?:search|eval|stats|eventstats|table|sort|head|rex|bin|where|fields|dedup)\b`],
      ["op", String.raw`\b(?:OR|AND|NOT|as|by)\b`],
      ["fn", String.raw`\b[a-z_]+(?=\()`],
      ["key", String.raw`[\w{}.]+(?==[^=])`],
      ["num", String.raw`\b\d+(?:\.\d+)?\b`],
    ],
    kql: [
      ["com", String.raw`//[^\n]*`],
      ["str", String.raw`@?"(?:\\.|[^"\\])*"`],
      ["kw", String.raw`\b(?:let|where|project|extend|summarize|by|and|or|not|in~|in|has_any|has|contains|startswith|endswith|matches regex)\b`],
      ["fn", String.raw`\b[a-z_]+(?=\()`],
      ["num", String.raw`\b\d+[mhd]?\b`],
    ],
    yaml: [
      ["com", String.raw`#[^\n]*`],
      ["key", String.raw`^[ \t-]*[\w|.\-]+(?=:)`],
      ["str", String.raw`'(?:[^'])*'`],
      ["op", String.raw`^---$`],
    ],
  };
  function highlight(code, lang) {
    const rules = LANGS[lang];
    if (!rules) return esc(code);
    const re = new RegExp(rules.map(([, s]) => `(${s})`).join("|"), "gm");
    let out = "", last = 0, m;
    while ((m = re.exec(code))) {
      if (m[0] === "") { re.lastIndex++; continue; }
      const i = m.slice(1).findIndex((g) => g !== undefined);
      out += esc(code.slice(last, m.index)) + `<span class="tk-${rules[i][0]}">${esc(m[0])}</span>`;
      last = m.index + m[0].length;
    }
    return out + esc(code.slice(last));
  }

  async function copyText(text, btn) {
    let ok = false;
    try { await navigator.clipboard.writeText(text); ok = true; } catch (_) {
      const ta = el("textarea", { style: "position:fixed;left:-9999px", "aria-hidden": "true" });
      ta.value = text; document.body.append(ta); ta.select();
      try { ok = document.execCommand("copy"); } catch (_) { ok = false; }
      ta.remove();
    }
    if (btn) {
      const label = btn.dataset.label || btn.textContent;
      btn.dataset.label = label;
      btn.textContent = ok ? "Copied" : "Copy failed";
      btn.classList.toggle("done", ok);
      setTimeout(() => { btn.textContent = label; btn.classList.remove("done"); }, 1500);
    }
    return ok;
  }

  function codeBlock(title, code, lang, badge) {
    const btn = el("button", { type: "button", class: "btn", "aria-label": `Copy ${title}` }, "Copy");
    btn.addEventListener("click", () => copyText(code.trimEnd(), btn));
    const pre = el("pre", { tabindex: "0", "aria-label": title });
    pre.append(el("code", { html: highlight(code.trimEnd(), lang) }));
    return el("div", { class: "code" },
      el("div", { class: "code-head" }, el("span", {}, title, badge ? " " : "", badge || ""), btn), pre);
  }

  const badge = (cls, text) => el("span", { class: `badge ${cls}` }, text);
  const attackBadge = (a) => a === "A" ? badge("b-a", "Web server") : badge("b-b", "Ransomware");
  const techUrl = (id) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;

  function tabKeys(list, onSelect) {
    list.addEventListener("keydown", (e) => {
      const tabs = [...list.querySelectorAll('[role="tab"]')];
      const i = tabs.indexOf(document.activeElement);
      if (i < 0) return;
      const d = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
      let j = d ? (i + d + tabs.length) % tabs.length : e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1 : -1;
      if (j < 0) return;
      e.preventDefault(); tabs[j].focus(); onSelect(tabs[j].dataset.id);
    });
  }

  function render(c) {
    const findings = Object.fromEntries(c.findings.map((f) => [f.id, f]));
    const recheck = Object.fromEntries(c.recheck.map((r) => [r.finding, r]));

    // Overview
    const m = c.meta;
    $("#meta-chips").append(
      el("li", { class: "chip crit" }, `Severity: ${m.severity}`),
      el("li", { class: "chip" }, m.report_type),
      el("li", { class: "chip" }, `Incident date: ${m.incident_date_cover}`),
      el("li", { class: "chip" }, m.incidents.join(" + ")),
      el("li", { class: "chip" }, m.tooling));
    const f3 = Object.fromEntries(findings.f3.results);
    [["412", "unique passwords tried"], [f3.Attempts_Per_Second + "/s", "guessing speed"],
     ["667", "files encrypted (410 + 257)"], ["0", "alerts raised during the attacks"]]
      .forEach(([b, s]) => $("#kpis").append(el("div", { class: "kpi" }, el("b", {}, b), el("span", {}, s))));
    $("#date-note").textContent = m.date_note;
    c.exec_summary.stakeholders.forEach((t) => $("#sum-stake").append(el("li", {}, t)));
    c.exec_summary.soc.forEach((t) => $("#sum-soc").append(el("li", {}, t)));
    c.assets.forEach((a) => $("#assets").append(el("tr", {}, el("td", {}, a.type), el("td", { class: "mono" }, a.id), el("td", {}, a.role), el("td", {}, a.impact))));
    c.key_findings.forEach((t) => $("#key-findings").append(el("li", {}, t)));
    c.data_sources.forEach(([s, v]) => $("#sources").append(el("tr", {}, el("td", { class: "mono" }, s), el("td", {}, v))));

    // Kill chain spine
    const spine = $("#spine");
    let lane = null;
    c.timeline.forEach((s) => {
      if (s.attack !== lane) {
        lane = s.attack;
        spine.append(el("li", { class: "lane-sep", "aria-hidden": "true", style: "display:block" },
          lane === "A" ? "Attack A · web server, 10 August 2016" : "Attack B · ransomware, 24 August 2016"));
      }
      const detail = s.added ? el("div", { class: "added-detail", hidden: true, id: `add-${s.id}` },
        "Not in the report. Source: ", el("span", { class: "mono" }, s.source)) : null;
      const btn = el("button", { type: "button", class: "stage", "aria-controls": s.finding ? "f-panel" : `add-${s.id}`,
        "aria-expanded": s.finding ? null : "false" },
        el("div", { class: "row" }, attackBadge(s.attack), el("span", { class: "s-name" }, s.stage),
          el("span", { class: "badge b-muted mono" }, s.technique), s.added ? badge("b-added", "Added") : null),
        el("h3", {}, s.title), el("p", {}, s.summary),
        el("span", { class: "go" }, s.finding ? `Open finding ${findings[s.finding].n} →` : "Show source"));
      btn.addEventListener("click", () => {
        if (s.finding) { selectFinding(s.finding, true); return; }
        const open = btn.getAttribute("aria-expanded") === "true";
        btn.setAttribute("aria-expanded", String(!open));
        detail.hidden = open;
      });
      spine.append(el("li", { class: `lane-${s.attack.toLowerCase()}${s.added ? " added" : ""}` },
        el("div", { class: "when" }, el("b", {}, s.stage), s.when), el("div", {}, btn, detail)));
    });

    // Findings explorer
    const list = $("#f-list"), panel = $("#f-panel");
    c.findings.forEach((f) => list.append(el("button", { type: "button", role: "tab", class: "f-tab", id: `tab-${f.id}`,
      "data-id": f.id, "aria-selected": "false", "aria-controls": "f-panel", tabindex: "-1",
      onclick: () => selectFinding(f.id) }, `Finding ${f.n}`, el("small", {}, f.title))));
    tabKeys(list, (id) => selectFinding(id));
    function selectFinding(id, jump, quiet) {
      const f = findings[id];
      if (!f) return;
      list.querySelectorAll('[role="tab"]').forEach((t) => {
        const on = t.dataset.id === id;
        t.setAttribute("aria-selected", String(on)); t.tabIndex = on ? 0 : -1;
      });
      panel.setAttribute("aria-labelledby", `tab-${id}`);
      const rc = recheck[id];
      panel.replaceChildren(
        el("div", { class: "row", style: "display:flex;gap:6px;flex-wrap:wrap;align-items:center" }, attackBadge(f.attack),
          ...f.techniques.map((t) => el("a", { class: "badge b-muted mono", href: techUrl(t), target: "_blank", rel: "noopener" }, t))),
        el("h3", { style: "margin-top:8px;font-size:1.35rem" }, `Finding ${f.n}: ${f.title}`),
        el("p", { class: "answer" }, el("b", {}, "Answer: "), f.answer),
        el("div", { class: "block" }, el("h4", {}, "Investigation query"), codeBlock(`SPL, finding ${f.n}`, f.spl, "spl")),
        el("div", { class: "block" }, el("h4", {}, "Query components"),
          el("div", { class: "table-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "Component"), el("th", { scope: "col" }, "Purpose"))),
            el("tbody", {}, f.components.map(([k, v]) => el("tr", {}, el("td", { class: "mono" }, k), el("td", {}, v))))))),
        el("div", { class: "block" }, el("h4", {}, "Result values (from the report's screenshot)"),
          el("dl", { class: "kv" }, f.results.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]))),
        el("div", { class: "block" }, el("h4", {}, "Evidence"), el("ul", {}, f.evidence.map((t) => el("li", {}, t)))),
        f.notes.length ? el("div", { class: "block review" }, el("h4", {}, "Review notes"), el("ul", {}, f.notes.map((t) => el("li", {}, t)))) : null,
        rc ? el("div", { class: "recheck" },
          rc.match === true ? badge("b-ok", "Re-checked: match") : badge("b-muted", "Not re-checked"),
          el("span", {}, `Report: ${rc.report}. Dataset: `, el("span", { class: "mono" }, rc.dataset))) : null);
      if (!quiet && location.hash !== `#finding-${id}`) history.replaceState(null, "", `#finding-${id}`);
      if (jump) {
        $("#findings").scrollIntoView({ block: "start" });
        panel.focus({ preventScroll: true });
      }
    }

    // ATT&CK matrix
    $("#attack-lede").textContent = `Techniques listed in the report, placed under their tactic in Enterprise ATT&CK ${c.attack_version}. Blue edge: web server attack. Burgundy edge: ransomware. Every ID and name was checked against the ATT&CK ${c.attack_version} STIX data.`;
    const order = ["TA0001", "TA0002", "TA0005", "TA0006", "TA0008", "TA0011", "TA0040"];
    const cols = {};
    c.attack.forEach((t) => t.current_tactics.forEach((tac) => (cols[tac.id] ||= { name: tac.name, items: [] }).items.push(t)));
    order.filter((id) => cols[id]).forEach((id) => {
      const col = el("div", { class: "tactic" }, el("h3", {}, cols[id].name, el("small", {}, id)));
      cols[id].items.forEach((t) => {
        const renamed = t.report_name.split(": ").pop() !== t.current_name;
        const moved = !t.current_tactics.some((x) => x.name === t.report_tactic);
        col.append(el("div", { class: `tech att-${t.attack.toLowerCase()}` },
          el("a", { href: techUrl(t.id), target: "_blank", rel: "noopener" }, t.id), " ", attackBadge(t.attack),
          el("div", {}, el("b", {}, t.current_name)),
          renamed ? el("span", { class: "was" }, `Report name: ${t.report_name}`) : null,
          moved ? el("span", { class: "was" }, `Report tactic: ${t.report_tactic}`) : null,
          el("span", { class: "ev" }, t.evidence)));
      });
      $("#matrix").append(col);
    });
    c.attack_notes.forEach((t) => $("#attack-notes").append(el("li", {}, t)));

    // IOCs
    const types = [...new Set(c.iocs.map((i) => i.type))];
    types.forEach((t) => $("#ioc-type").append(el("option", { value: t }, t)));
    const defangBtn = $("#defang");
    const defang = (i) => {
      if (defangBtn.getAttribute("aria-checked") !== "true") return i.value;
      if (i.type === "ipv4" || i.type === "domain") return i.value.replace(/\./g, "[.]");
      if (i.type === "url") return i.value.replace(/^http/i, "hxxp").replace(/^(hxxps?:\/\/)([^/]+)/, (_, s, h) => s + h.replace(/\./g, "[.]"));
      return i.value;
    };
    let shown = [];
    function drawIocs() {
      const q = $("#ioc-q").value.trim().toLowerCase(), ty = $("#ioc-type").value;
      shown = c.iocs.filter((i) => (!ty || i.type === ty) && (!q || (i.value + " " + i.context).toLowerCase().includes(q)));
      $("#ioc-body").replaceChildren(...shown.map((i) => {
        const v = defang(i);
        const b = el("button", { type: "button", class: "btn", "aria-label": `Copy ${i.type} ${v}` }, "Copy");
        b.addEventListener("click", () => copyText(v, b));
        return el("tr", {}, el("td", {}, i.type, i.added ? el("div", {}, badge("b-added", "Added")) : null),
          el("td", { class: "ioc-val" }, v), el("td", {}, i.context), el("td", { class: "act" }, b));
      }));
      $("#ioc-count").textContent = `${shown.length} of ${c.iocs.length} indicators shown`;
    }
    $("#ioc-q").addEventListener("input", drawIocs);
    $("#ioc-type").addEventListener("change", drawIocs);
    defangBtn.addEventListener("click", () => {
      defangBtn.setAttribute("aria-checked", String(defangBtn.getAttribute("aria-checked") !== "true"));
      drawIocs();
    });
    $("#ioc-copy-all").addEventListener("click", (e) => copyText(shown.map((i) => `${i.type}\t${defang(i)}\t${i.context}`).join("\n"), e.currentTarget));
    drawIocs();

    // Detection translator
    const rtabs = $("#rule-tabs"), rpanel = $("#rule-panel");
    c.rules.forEach((r) => rtabs.append(el("button", { type: "button", role: "tab", "data-id": String(r.n), id: `rtab-${r.n}`,
      "aria-selected": "false", "aria-controls": "rule-panel", tabindex: "-1", onclick: () => selectRule(String(r.n)) }, `Rule ${r.n}: ${r.title}`)));
    tabKeys(rtabs, selectRule);
    function selectRule(n) {
      const r = c.rules.find((x) => String(x.n) === n);
      rtabs.querySelectorAll('[role="tab"]').forEach((t) => { const on = t.dataset.id === n; t.setAttribute("aria-selected", String(on)); t.tabIndex = on ? 0 : -1; });
      rpanel.setAttribute("aria-labelledby", `rtab-${n}`);
      const f = findings[r.finding];
      rpanel.replaceChildren(
        el("h3", { style: "font-size:1.3rem" }, `Rule ${r.n}: ${r.title}`),
        el("div", { class: "rule-meta" },
          el("span", {}, "ATT&CK ", el("a", { class: "mono", href: techUrl(r.technique), target: "_blank", rel: "noopener" }, r.technique)),
          el("span", {}, `Level: ${r.level}`), el("span", {}, `Trigger: ${r.trigger}`),
          r.sigma_valid ? badge("b-ok", "Sigma validates with pySigma") : badge("b-added", "Sigma not validated")),
        el("p", {}, el("b", {}, "Against case 51489: "), r.case_value, " ",
          el("a", { href: `#finding-${f.id}`, onclick: (e) => { e.preventDefault(); selectFinding(f.id, true); } }, `Finding ${f.n} →`)),
        el("div", { class: "translate" },
          codeBlock(`Original investigation SPL (finding ${f.n})`, f.spl, "spl"),
          codeBlock("Sigma rule", r.sigma, "yaml"),
          codeBlock("Microsoft Sentinel KQL", r.kql, "kql", badge("b-added", "Not run against data")),
          codeBlock("SPL generated from the Sigma rule (pySigma Splunk backend)", r.spl_from_sigma, "spl")));
    }
    c.rule_changes.forEach((t) => $("#rule-changes").append(el("li", {}, t)));
    selectRule("1");

    // Response
    Object.entries(c.recommendations).forEach(([h, items]) => $("#recs").append(el("div", { class: "panel" }, el("h3", {}, h), el("ul", {}, items.map((t) => el("li", {}, t))))));
    c.gaps.forEach((row) => $("#gaps").append(el("tr", {}, row.map((v) => el("td", {}, v)))));
    c.d3fend.forEach((row) => $("#d3fend").append(el("tr", {}, row.map((v, i) => el("td", { class: i < 2 ? "mono" : null }, v)))));

    // 2026 update
    c.updates.forEach((u) => $("#updates").append(el("article", { class: "panel update", id: `u-${u.id}` },
      el("div", { class: "meta" },
        badge(u.effect.startsWith("replaces") ? "b-b" : "b-a", u.effect),
        badge(u.checked.startsWith("data") ? "b-ok" : "b-muted",
          u.checked.startsWith("data") ? (u.checked.includes("search") ? "Data + search" : "Data") : "Search")),
      el("h3", {}, u.topic), el("p", {}, u.what),
      el("p", { class: "link" }, el("b", {}, "Report link: "), u.report_link),
      el("ol", {}, u.sources.map((s) => el("li", {}, el("a", { href: s.url, target: "_blank", rel: "noopener" }, s.label)))))));

    // Section highlight in the nav
    const navLinks = [...document.querySelectorAll("nav.sections a")];
    const io = new IntersectionObserver((entries) => entries.forEach((e) => {
      if (e.isIntersecting) navLinks.forEach((a) => a.setAttribute("aria-current", String(a.hash === `#${e.target.id}`)));
    }), { rootMargin: "-40% 0px -55% 0px" });
    document.querySelectorAll("main > section").forEach((s) => io.observe(s));

    const fromHash = () => { const mm = location.hash.match(/^#finding-(f\d)$/); if (mm) selectFinding(mm[1], true); };
    window.addEventListener("hashchange", fromHash);
    const deep = /^#finding-f\d$/.test(location.hash);
    selectFinding(deep ? location.hash.slice(9) : "f1", deep, !deep);
  }

  fetch("case.json").then((r) => { if (!r.ok) throw new Error(r.status); return r.json(); }).then(render).catch((e) => {
    $("#main").prepend(el("div", { class: "panel review" }, `Could not load case data (${e.message}). Serve the docs folder over HTTP.`));
  });
})();
