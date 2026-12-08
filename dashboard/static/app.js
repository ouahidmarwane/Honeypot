/* Console SOC — interactions : raccourcis, graphiques, matrice, flux direct, rejeu */
(() => {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const fmt = (n) => Math.round(n).toLocaleString("fr-FR").replace(/ | /g, " ");
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  /* ---------------------------------------------------------------- toast */
  let toastT;
  function toast(msg) {
    const t = $("#toast");
    t.textContent = msg;
    t.classList.add("on");
    clearTimeout(toastT);
    toastT = setTimeout(() => t.classList.remove("on"), 1600);
  }

  /* ------------------------------------------------------- explications */
  const setExplain = (on) => {
    document.body.classList.toggle("no-explain", !on);
    localStorage.setItem("hp-explain", on ? "1" : "0");
  };
  setExplain(localStorage.getItem("hp-explain") !== "0");

  /* ------------------------------------------------------- compteurs */
  $$("[data-count]").forEach((el) => {
    const end = +el.dataset.count;
    if (reduce || !end) { el.textContent = fmt(end); return; }
    const t0 = performance.now(), d = 700;
    const step = (t) => {
      const p = Math.min(1, (t - t0) / d), e = 1 - Math.pow(1 - p, 3);
      el.textContent = fmt(end * e);
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  });

  /* ------------------------------------------------------- lumière souris */
  $$(".lit-zone").forEach((z) => z.addEventListener("pointermove", (e) => {
    const r = z.getBoundingClientRect();
    z.style.setProperty("--mx", `${e.clientX - r.left}px`);
    z.style.setProperty("--my", `${e.clientY - r.top}px`);
  }));

  /* ------------------------------------------------------- tableaux navigables */
  let curRow = -1;
  const rows = () => $$("table.rows tbody tr[data-href]");
  document.addEventListener("click", (e) => {
    const tr = e.target.closest("table.rows tbody tr[data-href]");
    if (tr && !e.target.closest("a")) location.href = tr.dataset.href;
  });
  function moveRow(d) {
    const rs = rows();
    if (!rs.length) return;
    rs[curRow]?.classList.remove("cur");
    curRow = Math.max(0, Math.min(rs.length - 1, curRow + d));
    rs[curRow].classList.add("cur");
    rs[curRow].scrollIntoView({ block: "nearest" });
  }

  /* ------------------------------------------------------- graphique principal */
  const tlData = $("#tl-data");
  if (tlData) drawTimeline($("#timeline"), JSON.parse(tlData.textContent));

  function drawTimeline(box, data) {
    const pts = data.points;
    if (!pts.length) return;
    const W = box.clientWidth, H = box.clientHeight, L = 40, R = 8, T = 12, B = 28;
    const iw = W - L - R, ih = H - T - B;
    const maxA = Math.max(4, ...pts.map((p) => p.auth));
    const maxC = Math.max(4, ...pts.map((p) => p.cmd));
    const nice = (m) => { const p = Math.pow(10, Math.floor(Math.log10(m))); return Math.ceil(m / p) * p; };
    const yA = nice(maxA), yC = nice(maxC);
    const x = (i) => L + (pts.length === 1 ? iw / 2 : (i / (pts.length - 1)) * iw);
    const ya = (v) => T + ih - (v / yA) * ih;
    const yc = (v) => T + ih - (v / yC) * ih * 0.62;
    const path = (fy, key) => {
      let d = "";
      pts.forEach((p, i) => {
        const X = x(i), Y = fy(p[key]);
        if (!i) d = `M${X},${Y}`;
        else { const px = x(i - 1), py = fy(pts[i - 1][key]), mx = (px + X) / 2; d += ` C${mx},${py} ${mx},${Y} ${X},${Y}`; }
      });
      return d;
    };
    const area = (d) => `${d} L${x(pts.length - 1)},${T + ih} L${x(0)},${T + ih} Z`;
    const dA = path(ya, "auth"), dC = path(yc, "cmd");
    const t0 = Date.parse(pts[0].t), t1 = Date.parse(pts[pts.length - 1].t);
    const xt = (t) => L + ((Date.parse(t) - t0) / Math.max(1, t1 - t0)) * iw;

    let grid = "";
    for (let k = 0; k <= 4; k++) {
      const Y = T + (ih * k) / 4;
      grid += `<line class="grid-l" x1="${L}" x2="${W - R}" y1="${Y}" y2="${Y}"/>`;
      grid += `<text class="axis" x="${L - 8}" y="${Y + 4}" text-anchor="end">${fmt(yA * (1 - k / 4))}</text>`;
    }
    const days = new Set();
    let labels = "";
    const hourly = data.hourly;
    const span = (t1 - t0) / 864e5;
    pts.forEach((p, i) => {
      const d = new Date(p.t);
      const key = d.toISOString().slice(0, 10);
      const show = hourly ? (span <= 1.5 ? d.getUTCHours() % 4 === 0 : d.getUTCHours() === 0 && !days.has(key)) : i % Math.ceil(pts.length / 10) === 0;
      if (!show) return;
      days.add(key);
      const lab = hourly && span <= 1.5 ? `${String(d.getUTCHours()).padStart(2, "0")} h`
        : d.toLocaleDateString("fr-FR", { day: "numeric", month: "short", timeZone: "UTC" });
      labels += `<text class="axis" x="${x(i)}" y="${H - 8}" text-anchor="middle">${lab}</text>`;
    });
    const marks = data.files.map((f) => `<circle class="file-mark" cx="${xt(f.t)}" cy="${T + ih}" r="4"><title>${esc(f.type)}</title></circle>`).join("");

    box.innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
      <defs>
        <linearGradient id="gcmd" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="rgb(94,224,138)" stop-opacity=".22"/><stop offset="1" stop-color="rgb(94,224,138)" stop-opacity="0"/></linearGradient>
        <linearGradient id="gbeam" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="rgb(94,224,138)" stop-opacity=".0"/><stop offset=".5" stop-color="rgb(94,224,138)" stop-opacity=".09"/><stop offset="1" stop-color="rgb(94,224,138)" stop-opacity=".0"/></linearGradient>
      </defs>
      ${grid}${labels}
      <rect class="beam" x="0" y="${T}" width="28" height="${ih}" fill="url(#gbeam)"/>
      <path class="a-auth" d="${area(dA)}"/><path class="s-auth" d="${dA}"/>
      <path class="a-cmd" d="${area(dC)}"/><path class="s-cmd" d="${dC}"/>
      ${marks}
      <line class="x-line" x1="0" x2="0" y1="${T}" y2="${T + ih}"/>
      <circle class="x-dot2" r="3.5"/><circle class="x-dot" r="4"/>
    </svg><div class="tip"></div>`;

    if (!reduce) {
      $$(".s-auth, .s-cmd", box).forEach((p) => {
        const len = p.getTotalLength();
        p.style.strokeDasharray = len; p.style.strokeDashoffset = len;
        p.getBoundingClientRect();
        p.style.transition = "stroke-dashoffset 1.2s cubic-bezier(.22,1,.36,1)";
        p.style.strokeDashoffset = 0;
      });
    }

    const svg = $("svg", box), tip = $(".tip", box), line = $(".x-line", box), dot = $(".x-dot", box), dot2 = $(".x-dot2", box), beam = $(".beam", box);
    box.addEventListener("pointermove", (e) => {
      const r = svg.getBoundingClientRect();
      const px = ((e.clientX - r.left) / r.width) * W;
      const i = Math.max(0, Math.min(pts.length - 1, Math.round(((px - L) / iw) * (pts.length - 1))));
      const p = pts[i], X = x(i);
      box.classList.add("hover");
      line.setAttribute("x1", X); line.setAttribute("x2", X);
      beam.setAttribute("x", X - 14);
      dot.setAttribute("cx", X); dot.setAttribute("cy", yc(p.cmd));
      dot2.setAttribute("cx", X); dot2.setAttribute("cy", ya(p.auth));
      const d = new Date(p.t);
      const when = d.toLocaleString("fr-FR", { weekday: "short", day: "numeric", month: "short", hour: hourly ? "2-digit" : undefined, minute: hourly ? "2-digit" : undefined, timeZone: "UTC" });
      tip.innerHTML = `<div class="t">${when} UTC</div>
        <div class="row"><span class="sw"></span>Tentatives d'accès<b>${fmt(p.auth)}</b></div>
        <div class="row"><span class="sw acc"></span>Commandes<b>${fmt(p.cmd)}</b></div>
        <div class="row"><span class="sw" style="background:#4a4a50"></span>Requêtes HTTP<b>${fmt(p.http)}</b></div>`;
      const tx = (X / W) * r.width;
      tip.style.left = `${Math.min(r.width - 200, Math.max(0, tx + 16))}px`;
      tip.style.top = "8px";
      tip.classList.add("on");
    });
    box.addEventListener("pointerleave", () => { box.classList.remove("hover"); tip.classList.remove("on"); });
  }

  /* ------------------------------------------------------- matrice : tiroir */
  const drawer = $("#drawer"), veil = $("#veil");
  async function openTechnique(id) {
    drawer.classList.add("on"); veil.classList.add("on");
    $("#drawer-title").textContent = id;
    $("#drawer-body").innerHTML = '<p class="muted">Chargement</p>';
    const r = await fetch(`/api/technique/${encodeURIComponent(id)}`);
    if (!r.ok) { $("#drawer-body").innerHTML = '<p class="muted">Technique introuvable</p>'; return; }
    const t = await r.json();
    $("#drawer-title").innerHTML = `<span class="mono acc">${esc(t.id)}</span> ${esc(t.name)}`;
    const ev = t.evidence.map((e) => `<div class="it"><span class="k" title="${esc(e.evidence)}">${esc(e.evidence)}</span><span class="n">${fmt(e.n)}</span></div>`).join("");
    const ips = t.ips.map((e) => `<a class="it" href="/attacker/${encodeURIComponent(e.src_ip)}"><span class="k">${esc(e.src_ip)}</span><span class="n">${fmt(e.n)}</span></a>`).join("");
    $("#drawer-body").innerHTML = `
      <dl class="kv"><dt>Tactique</dt><dd>${esc(t.tactic)}</dd><dt>Observations</dt><dd class="mono">${fmt(t.total)}</dd>
      <dt>Référence</dt><dd><a class="acc" href="${t.url}" target="_blank" rel="noreferrer noopener">attack.mitre.org</a></dd></dl>
      <h4 class="sec" style="font-weight:400;margin:24px 0 8px">Preuves observées</h4>
      <div class="rank">${ev || '<p class="muted">Aucune observation</p>'}</div>
      <h4 class="sec" style="font-weight:400;margin:24px 0 8px">IP qui l'utilisent le plus</h4>
      <div class="rank">${ips || '<p class="muted">Aucune</p>'}</div>`;
  }
  const closeDrawer = () => { drawer?.classList.remove("on"); veil?.classList.remove("on"); $("#help")?.classList.remove("on"); };
  document.addEventListener("click", (e) => {
    const c = e.target.closest("[data-tech]");
    if (c) { e.preventDefault(); openTechnique(c.dataset.tech); }
    if (e.target.closest("#veil, [data-close]")) closeDrawer();
    if (e.target.closest("[data-help]")) { $("#help").classList.add("on"); veil.classList.add("on"); }
  });

  /* ------------------------------------------------------- flux en direct */
  const feed = $("#feed"), led = $("#led"), lastEl = $("#sensor-last");
  const KIND = { auth: "auth", cmd: "cmd", http: "http", file: "fichier" };
  function evRow(e) {
    const ok = e.kind === "auth" && e.flag;
    const href = e.kind === "file" ? `/file/${e.ref}` : e.ref ? `/session/${e.ref}` : `/attacker/${encodeURIComponent(e.ip)}`;
    const a = document.createElement("a");
    a.className = `ev ${ok ? "ok" : ""} ${e.kind === "file" ? "file" : ""}`;
    a.href = href;
    a.innerHTML = `<span class="t">${esc(e.ts.slice(11, 16))}</span><span class="k">${ok ? "accès" : KIND[e.kind]}</span>
      <span class="d"><b>${esc(e.ip)}</b> ${esc(e.detail)}</span>`;
    return a;
  }
  // capteur de démo démarré : on interroge aussi hors de la page Situation (le voyant clignote partout)
  // (sauf sur la carte, qui interroge déjà le serveur toutes les 3 s : pas de double requête)
  const demoLive = document.body.hasAttribute("data-demo-live") && !$("#worldmap");
  if (feed || demoLive) {
    let since = feed?.dataset.since || "";
    const poll = async () => {
      try {
        const r = await fetch(`/api/live?since=${encodeURIComponent(since)}`);
        const j = await r.json();
        if (j.events.length) {
          since = j.events[0].ts;
          if (feed) {
            j.events.slice().reverse().forEach((e) => {
              const row = evRow(e);
              row.classList.add("new");
              feed.prepend(row);
            });
            $$(".ev", feed).slice(30).forEach((n) => n.remove());
          }
          led?.classList.remove("blip"); void led?.offsetWidth; led?.classList.add("blip", "on");
          if (lastEl) lastEl.textContent = "dernier événement à l'instant";
        }
      } catch (_) { /* hors ligne : on réessaie */ }
    };
    setInterval(poll, 5000);
  }

  /* ------------------------------------------------------- rejeu de session */
  const rp = $("#replay-data");
  let player = null;
  if (rp) player = makePlayer(JSON.parse(rp.textContent));

  function makePlayer(d) {
    const screen = $("#screen"), bar = $("#progress"), playBtn = $("#play"), speedEl = $("#speed");
    const cmds = d.cmds;
    let i = 0, ch = 0, playing = false, speed = 1, timer = null;
    const prompt = `<span class="pr">${esc(d.user)}@${esc(d.host)}</span>:~# `;
    const speeds = [1, 2, 4, 8];
    function header() {
      screen.innerHTML = `<span class="ln meta-ln">${esc(d.banner)}</span>`;
    }
    function renderTags(c) {
      return c.tech.length ? `<span class="tg">${c.tech.map((t) => `<a class="tag acc" data-tech="${esc(t.id)}" title="${esc(t.name)}">${esc(t.id)}</a>`).join("")}</span>` : "";
    }
    function line(c, text, done) {
      return `<span class="ts">${esc(c.ts.slice(11, 19))}</span>${prompt}${esc(text)}${done ? renderTags(c) : '<span class="caret"></span>'}`;
    }
    function full() {
      header();
      cmds.forEach((c) => screen.insertAdjacentHTML("beforeend", `<span class="ln">${line(c, c.command, true)}</span>`));
      i = cmds.length; update();
    }
    function update() {
      bar.style.setProperty("--p", `${cmds.length ? (100 * i) / cmds.length : 100}%`);
      $("#pos").textContent = `${Math.min(i, cmds.length)} / ${cmds.length}`;
      playBtn.innerHTML = playing ? iconPause + "Pause" : iconPlay + (i >= cmds.length ? "Rejouer" : "Lecture");
      speedEl.textContent = `×${speed}`;
    }
    const iconPlay = '<svg class="i" viewBox="0 0 24 24"><path d="M7 5v14l11-7z"/></svg>';
    const iconPause = '<svg class="i" viewBox="0 0 24 24"><path d="M8 5v14M16 5v14"/></svg>';
    function tick() {
      if (!playing) return;
      if (i >= cmds.length) { playing = false; update(); return; }
      const c = cmds[i];
      let ln = screen.lastElementChild;
      if (ch === 0) { ln = document.createElement("span"); ln.className = "ln"; screen.appendChild(ln); }
      ch = Math.min(c.command.length, ch + Math.max(1, Math.round(speed)));
      const done = ch >= c.command.length;
      ln.innerHTML = line(c, c.command.slice(0, ch), done);
      screen.scrollTop = screen.scrollHeight;
      if (done) {
        i++; ch = 0; update();
        const gap = i < cmds.length ? Math.min(1400, Math.max(250, (Date.parse(cmds[i].ts) - Date.parse(c.ts)) / 4)) : 0;
        timer = setTimeout(tick, gap / speed);
      } else timer = setTimeout(tick, 28 / speed);
    }
    function toggle() {
      if (!cmds.length) return;
      if (i >= cmds.length) { header(); i = 0; ch = 0; }
      playing = !playing; update();
      if (playing) tick(); else clearTimeout(timer);
    }
    function step(dir) {
      clearTimeout(timer); playing = false; ch = 0;
      i = Math.max(0, Math.min(cmds.length, i + dir));
      header();
      cmds.slice(0, i).forEach((c) => screen.insertAdjacentHTML("beforeend", `<span class="ln">${line(c, c.command, true)}</span>`));
      screen.scrollTop = screen.scrollHeight; update();
    }
    function cycleSpeed(dir = 1) {
      speed = speeds[(speeds.indexOf(speed) + (dir > 0 ? 1 : speeds.length - 1)) % speeds.length];
      update(); toast(`Vitesse ×${speed}`);
    }
    playBtn.addEventListener("click", toggle);
    $("#prev").addEventListener("click", () => step(-1));
    $("#next").addEventListener("click", () => step(1));
    $("#all").addEventListener("click", () => { clearTimeout(timer); playing = false; full(); });
    speedEl.addEventListener("click", () => cycleSpeed(1));
    header(); update();
    if (cmds.length && !reduce) setTimeout(toggle, 400); else full();
    return { toggle, step, cycleSpeed, restart: () => { clearTimeout(timer); playing = false; header(); i = 0; ch = 0; toggle(); } };
  }

  /* ------------------------------------------------------- carte des comportements (IA) */
  const mapData = $("#map-data"), aiMap = $("#ai-map");
  if (mapData && aiMap) drawMap(aiMap, JSON.parse(mapData.textContent));

  /* Carte en « territoires » : chaque campagne est une zone délimitée et nommée,
     les sessions identiques fusionnent en un seul point dont la taille donne le nombre. */
  function drawMap(box, pts) {
    if (!pts.length) { box.innerHTML = '<p class="empty">Pas assez de sessions pour la carte</p>'; return; }
    const info = {};
    JSON.parse($("#camp-data")?.textContent || "[]").forEach((c) => { info[c.id] = c; });
    const W = box.clientWidth, H = box.clientHeight, padX = 40, padY = 36;
    const sx = (x) => padX + x * (W - 2 * padX), sy = (y) => padY + (1 - y) * (H - 2 * padY);

    // 1. fusion des sessions qui tombent au même endroit (cellule de 7 px, même campagne)
    const cells = {};
    pts.forEach((p) => {
      const X = sx(p.x), Y = sy(p.y), k = `${p.c || "-"}:${Math.round(X / 7)}:${Math.round(Y / 7)}`;
      const g = (cells[k] ||= { x: 0, y: 0, list: [], c: p.c, a: false, sc: 0 });
      g.x += X; g.y += Y; g.list.push(p); g.a ||= p.a; g.sc = Math.max(g.sc, p.sc);
    });
    const marks = Object.values(cells).map((g) => ({ ...g, x: g.x / g.list.length, y: g.y / g.list.length, n: g.list.length }));
    marks.forEach((m) => { m.r = Math.min(11, 2.5 + Math.sqrt(m.n) * 1.5); });

    // 2. contour de chaque campagne : enveloppe convexe élargie et arrondie
    const hull = (P) => {
      const s = [...P].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
      const cross = (o, a, b) => (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0]);
      const lo = [], up = [];
      for (const p of s) { while (lo.length >= 2 && cross(lo[lo.length - 2], lo[lo.length - 1], p) <= 0) lo.pop(); lo.push(p); }
      for (const p of s.reverse()) { while (up.length >= 2 && cross(up[up.length - 2], up[up.length - 1], p) <= 0) up.pop(); up.push(p); }
      return lo.slice(0, -1).concat(up.slice(0, -1));
    };
    const smooth = (V) => {
      const mid = (a, b) => [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2];
      let d = `M${mid(V[V.length - 1], V[0]).join(",")}`;
      V.forEach((v, i) => { d += ` Q${v.join(",")} ${mid(v, V[(i + 1) % V.length]).join(",")}`; });
      return d + "Z";
    };
    const zones = {};
    marks.forEach((m) => { if (m.c) (zones[m.c] ||= []).push(m); });
    const shapes = Object.entries(zones).map(([c, all]) => {
      // cœur de la campagne : centre pondéré, puis 80 % des points les plus proches (les isolés n'étirent pas la zone)
      const tot = all.reduce((a, m) => a + m.n, 0);
      const mx = all.reduce((a, m) => a + m.x * m.n, 0) / tot, my = all.reduce((a, m) => a + m.y * m.n, 0) / tot;
      const sorted = [...all].sort((a, b) => Math.hypot(a.x - mx, a.y - my) - Math.hypot(b.x - mx, b.y - my));
      const ms = all.length > 4 ? sorted.slice(0, Math.max(3, Math.ceil(all.length * 0.8))) : all;
      const cx = ms.reduce((a, m) => a + m.x, 0) / ms.length, cy = ms.reduce((a, m) => a + m.y, 0) / ms.length;
      let V = hull(ms.map((m) => [m.x, m.y]));
      if (V.length < 3) {  // campagne concentrée en un point : petit cercle
        V = Array.from({ length: 8 }, (_, i) => [cx + Math.cos(i * Math.PI / 4), cy + Math.sin(i * Math.PI / 4)]);
      }
      const grow = 12 + Math.max(...ms.map((m) => m.r));
      V = V.map(([x, y]) => { const dx = x - cx, dy = y - cy, l = Math.hypot(dx, dy) || 1; return [x + dx / l * grow, y + dy / l * grow]; });
      const top = Math.min(...V.map((v) => v[1]));
      // campagne trop dispersée pour former un « territoire » : on la nomme sans dessiner de zone
      const area = Math.abs(V.reduce((a, v, i) => { const w = V[(i + 1) % V.length]; return a + v[0] * w[1] - w[0] * v[1]; }, 0)) / 2;
      const spread = area > W * H * 0.25;
      return { c, d: spread ? null : smooth(V), cx, top: spread ? cy - 10 : top, n: tot, meta: info[c] || { label: c, size: tot, new: false } };
    });

    // 3. étiquettes : les plus grandes campagnes et les nouvelles, sans chevauchement
    const placed = [];
    const labels = shapes.filter((s) => s.n >= 4 || s.meta.new).sort((a, b) => (b.meta.new - a.meta.new) || b.n - a.n).map((s) => {
      const text = s.meta.label.length > 26 ? s.meta.label.slice(0, 25) + "…" : s.meta.label;
      const w = (text.length + String(s.n).length + 3) * 6.6, h = 14;
      const x = Math.max(4, Math.min(W - w - 4, s.cx - w / 2)), y = Math.max(14, s.top - 6);
      const box2 = [x - 4, y - h, x + w + 4, y + 4];
      if (placed.some((b) => !(box2[2] < b[0] || box2[0] > b[2] || box2[3] < b[1] || box2[1] > b[3]))) return "";
      placed.push(box2);
      return `<g class="lbl ${s.meta.new ? "new" : ""}" data-c="${esc(s.c)}"><rect x="${x - 4}" y="${y - 11}" width="${w + 8}" height="16" rx="4"/>`
        + `<text x="${x}" y="${y}">${esc(text)} <tspan class="n">${s.n}</tspan></text></g>`;
    }).join("");

    let grid = "";
    for (let i = 1; i < 8; i++) grid += `<line class="gd" x1="${(W * i) / 8}" x2="${(W * i) / 8}" y1="0" y2="${H}"/>`;
    for (let i = 1; i < 6; i++) grid += `<line class="gd" x1="0" x2="${W}" y1="${(H * i) / 6}" y2="${(H * i) / 6}"/>`;
    const hulls = shapes.filter((s) => s.d).map((s) => `<path class="hull ${s.meta.new ? "new" : ""}" data-c="${esc(s.c)}" d="${s.d}"/>`).join("");
    const dots = marks.map((m, i) => `<circle class="pt ${info[m.c]?.new ? "new" : ""}" data-i="${i}" data-c="${esc(m.c || "")}" cx="${m.x.toFixed(1)}" cy="${m.y.toFixed(1)}" r="${m.r.toFixed(1)}" style="animation-delay:${Math.min(i, 200) * 3}ms"/>`).join("");
    const rings = marks.filter((m) => m.a).map((m) => `<circle class="ring" data-c="${esc(m.c || "")}" cx="${m.x.toFixed(1)}" cy="${m.y.toFixed(1)}" r="${(m.r + 4).toFixed(1)}"/>`).join("");
    box.innerHTML = `<svg viewBox="0 0 ${W} ${H}">${grid}${hulls}${dots}${rings}${labels}</svg><div class="tip"></div>`;

    const tip = $(".tip", box);
    box.addEventListener("pointermove", (e) => {
      const t = e.target.closest(".pt");
      if (!t) { tip.classList.remove("on"); return; }
      const m = marks[+t.dataset.i];
      const ips = [...new Set(m.list.map((p) => p.ip))];
      const camp = m.c ? (info[m.c]?.label || m.c) : "aucune (session isolée)";
      tip.innerHTML = `<div class="t">${esc(ips.slice(0, 3).join(", "))}${ips.length > 3 ? ` +${ips.length - 3}` : ""}</div>
        <div class="row">Sessions<b>${m.n}</b></div>
        <div class="row">Score d'anomalie<b>${m.sc}</b></div>
        <div class="row" style="align-items:flex-start">Campagne<b style="max-width:160px;text-align:right">${esc(camp)}</b></div>
        ${m.a ? '<div class="row">Comportement inhabituel</div>' : ""}`;
      const r = box.getBoundingClientRect();
      tip.style.left = `${Math.min(r.width - 230, e.clientX - r.left + 14)}px`;
      tip.style.top = `${Math.max(0, e.clientY - r.top - 20)}px`;
      tip.classList.add("on");
    });
    box.addEventListener("pointerleave", () => { tip.classList.remove("on"); focus(null); });
    box.addEventListener("click", (e) => {
      const t = e.target.closest(".pt");
      if (!t) return;
      const m = marks[+t.dataset.i];
      location.href = `/session/${(m.list.find((p) => p.a) || m.list[0]).s}`;
    });
    // isoler une campagne : survol de sa zone, de son étiquette ou de sa ligne dans la liste
    function focus(c) {
      box.classList.toggle("focus", !!c);
      $$(".pt, .ring, .hull, .lbl", box).forEach((el) => el.classList.toggle("on", !!c && el.dataset.c === c));
      $$(".camp[data-camp]").forEach((el) => el.classList.toggle("on", !!c && el.dataset.camp === c));
    }
    $$(".hull, .lbl", box).forEach((el) => {
      el.addEventListener("pointerenter", () => focus(el.dataset.c));
    });
    $$(".pt", box).forEach((el) => el.addEventListener("pointerenter", () => el.dataset.c && focus(el.dataset.c)));
    $$(".camp[data-camp]").forEach((el) => {
      el.addEventListener("pointerenter", () => focus(el.dataset.camp));
      el.addEventListener("pointerleave", () => focus(null));
    });
  }

  /* ------------------------------------------------------- confirmation des actions irréversibles */
  document.addEventListener("submit", (e) => {
    const msg = e.target.dataset.confirm;
    if (msg && !confirm(msg)) e.preventDefault();
  });

  /* ------------------------------------------------------- copier une configuration */
  document.addEventListener("click", async (e) => {
    const b = e.target.closest("[data-copy]");
    if (!b) return;
    e.preventDefault();
    try { await navigator.clipboard.writeText(b.dataset.copy); toast("Copié dans le presse-papiers"); }
    catch (_) { toast("Copie impossible : sélectionnez le texte"); }
  });

  /* ------------------------------------------------------- raccourcis clavier */
  const GO = { o: "/", c: "/map", a: "/attackers", i: "/credentials", s: "/sessions", f: "/files", w: "/http", m: "/mitre", n: "/ai", r: "/recommendations", v: "/sensors" };
  const RANGE = { 1: "24h", 2: "7d", 3: "14d", 4: "all" };
  let gPending = false, gTimer;
  document.addEventListener("keydown", (e) => {
    const typing = e.target instanceof Element && e.target.matches("input, textarea, select");
    if (e.key === "Escape") { closeDrawer(); if (typing) e.target.blur(); return; }
    if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
    if (gPending) {
      gPending = false; document.body.classList.remove("show-keys");
      if (GO[e.key]) {
        e.preventDefault();
        const r = new URLSearchParams(location.search).get("r");
        location.href = GO[e.key] + (r ? `?r=${r}` : "");
      }
      return;
    }
    if (player) {
      if (e.key === " ") { e.preventDefault(); player.toggle(); return; }
      if (e.key === "ArrowLeft") { player.step(-1); return; }
      if (e.key === "ArrowRight") { player.step(1); return; }
      if (e.key === "+" || e.key === "=") { player.cycleSpeed(1); return; }
      if (e.key === "-") { player.cycleSpeed(-1); return; }
      if (e.key === "r") { player.restart(); return; }
    }
    switch (e.key) {
      case "g":
        gPending = true; document.body.classList.add("show-keys");
        clearTimeout(gTimer); gTimer = setTimeout(() => { gPending = false; document.body.classList.remove("show-keys"); }, 1500);
        break;
      case "/": e.preventDefault(); $("#q")?.focus(); break;
      case "?": $("#help").classList.toggle("on"); veil.classList.toggle("on", $("#help").classList.contains("on")); break;
      case "e": {
        const on = document.body.classList.contains("no-explain");
        setExplain(on); toast(on ? "Explications affichées" : "Explications masquées"); break;
      }
      case "j": moveRow(1); break;
      case "k": moveRow(-1); break;
      case "Enter": { const r = rows()[curRow]; if (r) location.href = r.dataset.href; break; }
      case "1": case "2": case "3": case "4":
        if (document.body.dataset.ranged) {
          const u = new URL(location.href); u.searchParams.set("r", RANGE[e.key]); location.href = u;
        }
        break;
    }
  });
})();
