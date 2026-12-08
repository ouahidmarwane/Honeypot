/* Carte du monde interactive : zoom / déplacement, pays attaquants colorés, lignes source -> honeypot,
   incidents publics, attaques en temps réel. */
(() => {
  "use strict";
  const el = document.getElementById("worldmap");
  if (!el) return;
  const panel = document.getElementById("map-panel");
  // « map-data » : ancien nom, encore servi par un dashboard pas redémarré depuis la mise à jour du gabarit
  const data = JSON.parse((document.getElementById("world-data") || document.getElementById("map-data")).textContent);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmt = (n) => Math.round(n).toLocaleString("fr-FR").replace(/ | /g, " ");
  const plural = (n, w) => `${fmt(n)} ${w}${n > 1 ? "s" : ""}`;
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const MAX_LINKS = 160;  // performance : seules les sources les plus actives ont une ligne animée

  if (!window.d3 || !window.topojson) {
    el.innerHTML = '<p class="empty">Bibliothèques de carte indisponibles (pas d\'accès Internet ?). Lancez <span class="mono">python scripts/fetch_geo.py</span> pour les installer en local.</p>';
    return;
  }

  /* ------------------------------------------------------- mise en place */
  let W = el.clientWidth, H = el.clientHeight;
  const proj = d3.geoNaturalEarth1();
  const path = d3.geoPath(proj);
  const svg = d3.create("svg").attr("role", "img").attr("aria-label", "Carte du monde des attaques");
  const gZoom = svg.append("g");
  const gBase = gZoom.append("g"), gLinks = gZoom.append("g"), gPts = gZoom.append("g"), gInc = gZoom.append("g"),
    gFx = gZoom.append("g"), gTarget = gZoom.append("g");
  const tip = document.createElement("div");
  tip.className = "tip";

  const maxN = d3.max(data.points, (p) => p.n) || 1;
  const radius = d3.scaleSqrt().domain([1, maxN]).range([2.5, 13]).clamp(true);
  const width = d3.scaleSqrt().domain([1, maxN]).range([0.8, 3.5]).clamp(true);
  const opac = d3.scaleSqrt().domain([1, maxN]).range([0.22, 0.75]).clamp(true);
  const keyOf = (lat, lon) => `${Math.round(lat * 10) / 10},${Math.round(lon * 10) / 10}`;
  const sources = new Map();   // clé lieu -> {p, dot, link}
  const countries = new Map(); // feature -> {n, node}
  let features = [], k = 1, target = null, nLinks = 0;

  function place(e, html) {
    tip.innerHTML = html;
    const r = el.getBoundingClientRect();
    tip.style.left = `${Math.min(e.clientX - r.left + 14, r.width - tip.offsetWidth - 8)}px`;
    tip.style.top = `${Math.min(e.clientY - r.top + 14, r.height - tip.offsetHeight - 8)}px`;
    tip.style.opacity = 1;
  }
  const hide = () => { tip.style.opacity = 0; };

  /* courbe source -> honeypot, bombée vers le haut */
  function curve(a, b) {
    const [x0, y0] = a, [x1, y1] = b;
    const dx = x1 - x0, dy = y1 - y0, d = Math.hypot(dx, dy) || 1;
    const lift = Math.min(H * 0.25, d * 0.3);
    const cx = (x0 + x1) / 2 + (dy / d) * lift * (dx < 0 ? -1 : 1), cy = (y0 + y1) / 2 - Math.abs(dx / d) * lift;
    return `M${x0},${y0} Q${cx},${cy} ${x1},${y1}`;
  }

  function where(p) { return [p.city, p.country].filter(Boolean).join(", "); }

  function sourceTip(e, p) {
    place(e, `<b>${esc(where(p))}</b> → ${esc(data.target ? data.target.label : "honeypot")}<br>${plural(p.n, "attaque")} · ${plural(p.ips, "IP")}<br>ex. ${esc(p.top)} · clic : fiche`);
  }

  function highlight(s, on) {
    s.dot?.classed("on", on);
    s.link?.classed("on", on).raise();
  }

  function drawSource(p, withLink = true) {
    const xy = proj([p.lon, p.lat]);
    if (!xy) return;
    const s = { p, xy };
    if (withLink && target && nLinks < MAX_LINKS && Math.hypot(xy[0] - target[0], xy[1] - target[1]) > 3) {
      nLinks++;
      s.link = gLinks.append("path").attr("class", "link").attr("d", curve(xy, target))
        .style("stroke-width", width(p.n)).style("--o", opac(p.n));
    }
    s.dot = gPts.append("circle").attr("class", "pt").attr("cx", xy[0]).attr("cy", xy[1])
      .attr("data-r", radius(p.n)).attr("r", radius(p.n) / Math.sqrt(k));
    for (const node of [s.dot, s.link].filter(Boolean)) {
      node.on("mousemove", (e) => { sourceTip(e, s.p); highlight(s, true); })
        .on("mouseleave", () => { hide(); highlight(s, false); })
        .on("click", () => { location.href = `/attacker/${encodeURIComponent(s.p.top)}`; });
    }
    sources.set(keyOf(p.lat, p.lon), s);
    paintCountry(p, p.n);
  }

  function resize(s) {
    s.dot.attr("data-r", radius(s.p.n)).attr("r", radius(s.p.n) / Math.sqrt(k));
    s.link?.style("stroke-width", width(s.p.n)).style("--o", opac(s.p.n));
  }

  /* pays attaquant : couleur proportionnelle au volume (point dans polygone) */
  let maxCountry = 1;
  function paintCountry(p, add) {
    const f = features.find((ft) => d3.geoContains(ft, [p.lon, p.lat]));
    if (!f) return;
    const c = countries.get(f) || { n: 0, name: p.country };
    c.n += add;
    countries.set(f, c);
    maxCountry = Math.max(maxCountry, c.n);
  }
  function refreshCountries() {
    gBase.selectAll(".land").each(function (f) {
      const c = countries.get(f);
      if (c) d3.select(this).classed("hit", true).style("--a", (0.08 + 0.32 * Math.sqrt(c.n / maxCountry)).toFixed(3));
    });
  }

  /* ------------------------------------------------------- zoom */
  const zoom = d3.zoom().scaleExtent([1, 14]).on("zoom", (e) => {
    k = e.transform.k;
    gZoom.attr("transform", e.transform);
    gPts.selectAll(".pt").attr("r", function () { return this.dataset.r / Math.sqrt(k); });
    gTarget.selectAll("circle").attr("r", function () { return this.dataset.r / Math.sqrt(k); });
    gInc.selectAll(".inc").attr("transform", function () { return `translate(${this.dataset.x},${this.dataset.y}) scale(${1 / Math.sqrt(k)})`; });
    hide();
  });

  /* ------------------------------------------------------- incidents publics (veille cyber) */
  const DIAMOND = "M0,-6L6,0L0,6L-6,0Z";
  let loaded = false, firstInc = true;
  function drawIncidents(list) {
    if (!loaded) return;
    const shown = list.filter((i) => i.country);
    gInc.selectAll(".inc").data(shown, (d) => d.id).join(
      (enter) => enter.append("path")
        .attr("d", DIAMOND)
        .each(function (d) {
          const xy = proj([d.country.lon, d.country.lat]) || [0, 0];
          this.dataset.x = xy[0]; this.dataset.y = xy[1];
          if (!d.archive && !firstInc) pulse(xy, "web");  // nouvel article en direct : signal sur la carte
        })
        .attr("transform", function () { return `translate(${this.dataset.x},${this.dataset.y}) scale(${1 / Math.sqrt(k)})`; })
        .on("mousemove", (e, d) => {
          const org = d.org?.name || d.victim || d.product || "Incident";
          const day = new Date(d.ts).toLocaleDateString("fr-FR", { day: "numeric", month: "short", year: "numeric" });
          place(e, `<b>${esc(org)}</b> · ${esc(d.country.name)}<br>${esc(d.types.map((t) => t.label).join(", "))}<br><span class="muted">${esc(day)} · clic : détail</span>`);
        })
        .on("mouseleave", hide)
        .on("click", (e, d) => window.hpOpenIncident?.(d.id)),
    ).attr("class", (d) => `inc sev-${d.severity}${d.archive ? " archive" : ""}`);
    firstInc = false;
  }
  window.addEventListener("hp:incidents", (e) => drawIncidents(e.detail));
  window.addEventListener("hp:locate", (e) => {
    const d = e.detail, xy = d.country && proj([d.country.lon, d.country.lat]);
    if (!xy) return;
    el.classList.remove("no-incidents");
    panel.querySelector('[data-map="incidents"]')?.setAttribute("aria-pressed", "true");
    panel.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
    svg.transition().duration(reduce ? 0 : 900)
      .call(zoom.transform, d3.zoomIdentity.translate(W / 2, H / 2).scale(5).translate(-xy[0], -xy[1]))
      .on("end", () => { pulse(xy, "web"); pulse(xy, "web"); });
    gInc.selectAll(".inc").classed("on", (x) => x.id === d.id);
  });

  function layout() {
    W = el.clientWidth; H = el.clientHeight;
    svg.attr("viewBox", `0 0 ${W} ${H}`);
    zoom.translateExtent([[-W * 0.25, -H * 0.25], [W * 1.25, H * 1.25]]).extent([[0, 0], [W, H]]);
  }

  fetch(data.atlas).then((r) => r.json()).then((world) => {
    const all = topojson.feature(world, world.objects.countries).features;
    features = all.filter((f) => f.id !== "010");  // sans l'Antarctique : la carte occupe mieux l'espace
    layout();
    proj.fitExtent([[16, 70], [W - 16, H - 40]], { type: "FeatureCollection", features });
    gBase.append("path").datum({ type: "Sphere" }).attr("class", "sphere").attr("d", path);
    gBase.append("path").datum(d3.geoGraticule10()).attr("class", "grat").attr("d", path);
    gBase.selectAll(".land").data(all).join("path").attr("class", "land").attr("d", path)
      .on("mousemove", (e, f) => {
        const c = countries.get(f);
        place(e, `<b>${esc(c?.name || f.properties.name)}</b><br>${c ? plural(c.n, "attaque") : "aucune attaque"}`);
      })
      .on("mouseleave", hide);

    target = data.target && proj([data.target.lon, data.target.lat]);
    // les sources les plus actives d'abord : ce sont elles qui reçoivent une ligne
    data.points.slice().sort((a, b) => b.n - a.n).forEach((p) => drawSource(p));
    refreshCountries();
    if (target) {
      gTarget.append("circle").attr("class", "target-ring").attr("cx", target[0]).attr("cy", target[1]).attr("data-r", 9).attr("r", 9);
      gTarget.append("circle").attr("class", "target").attr("cx", target[0]).attr("cy", target[1]).attr("data-r", 5).attr("r", 5)
        .on("mousemove", (e) => place(e, `<b>Honeypot</b> · ${esc(data.target.label)}<br>${plural(d3.sum(data.points, (p) => p.n), "attaque")} reçues`))
        .on("mouseleave", hide);
    }
    svg.call(zoom).on("dblclick.zoom", null);
    svg.on("dblclick", (e) => { const [x, y] = d3.pointer(e); svg.transition().duration(500).call(zoom.scaleBy, 2, [x, y]); });
    el.replaceChildren(svg.node(), tip);
    loaded = true;
    if (window.hpIncidents) drawIncidents(window.hpIncidents);
    poll();
    setInterval(poll, 3000);
  }).catch((err) => {
    console.error(err);
    el.innerHTML = '<p class="empty">Fond de carte indisponible. Lancez <span class="mono">python scripts/fetch_geo.py</span> pour l\'installer en local.</p>';
  });

  /* performance : les animations CSS (lignes, anneau du honeypot) s'arrêtent quand la carte n'est pas
     visible à l'écran ou que l'onglet est masqué */
  const pause = () => el.classList.toggle("paused", document.hidden || !onScreen);
  let onScreen = true;
  new IntersectionObserver(([e]) => { onScreen = e.isIntersecting; pause(); }).observe(el);
  document.addEventListener("visibilitychange", pause);

  /* ------------------------------------------------------- contrôles */
  const linesBtn = panel.querySelector('[data-map="lines"]');
  function action(a) {
    const t = svg.transition().duration(reduce ? 0 : 400);
    if (a === "in") t.call(zoom.scaleBy, 1.6);
    else if (a === "out") t.call(zoom.scaleBy, 1 / 1.6);
    else if (a === "reset") t.call(zoom.transform, d3.zoomIdentity);
    else if (a === "lines") {
      const off = el.classList.toggle("no-lines");
      linesBtn.setAttribute("aria-pressed", String(!off));
    } else if (a === "incidents") {
      const off = el.classList.toggle("no-incidents");
      panel.querySelector('[data-map="incidents"]').setAttribute("aria-pressed", String(!off));
    } else if (a === "full") {
      if (document.fullscreenElement) document.exitFullscreen(); else panel.requestFullscreen?.();
    }
  }
  panel.addEventListener("click", (e) => { const b = e.target.closest("[data-map]"); if (b) action(b.dataset.map); });
  document.addEventListener("keydown", (e) => {
    if ((e.target instanceof Element && e.target.matches("input, textarea, select")) || e.ctrlKey || e.metaKey || e.altKey) return;
    if (document.body.classList.contains("show-keys")) return;  // « g » + lettre : navigation de app.js
    const a = { "+": "in", "=": "in", "-": "out", 0: "reset", l: "lines", i: "incidents", p: "full" }[e.key];
    if (a) { e.preventDefault(); action(a); }
  });

  /* ------------------------------------------------------- temps réel */
  const feed = document.getElementById("map-feed");
  const rateEl = document.getElementById("map-rate");
  const seen = [];
  let since = data.since || "";
  const tone = (e) => (e.kind === "file" || (e.kind === "auth" && e.flag)) ? "bad" : (e.kind === "http" && e.flag) ? "web" : "";
  const KIND = { auth: "auth", cmd: "cmd", http: "http", file: "fichier" };

  function pulse(xy, cls) {
    const c = gFx.append("circle").attr("class", `pulse ${cls}`).attr("cx", xy[0]).attr("cy", xy[1]).attr("r", 5 / Math.sqrt(k));
    setTimeout(() => c.remove(), 1700);
  }

  function shot(from, cls) {
    const p = gFx.append("path").attr("class", `arc ${cls}`).attr("d", curve(from, target));
    const len = p.node().getTotalLength();
    p.attr("stroke-dasharray", `${len} ${len}`);
    const run = p.node().animate([{ strokeDashoffset: len }, { strokeDashoffset: 0 }],
      { duration: reduce ? 1 : 1200, easing: "cubic-bezier(.22,1,.36,1)", fill: "forwards" });
    run.onfinish = () => {
      pulse(target, cls);
      p.node().animate([{ opacity: 1 }, { opacity: 0 }], { duration: 800, fill: "forwards" }).onfinish = () => p.remove();
    };
  }

  function grow(e) {
    const s = sources.get(keyOf(e.lat, e.lon));
    if (s) {
      s.p.n += 1;
      resize(s);
      paintCountry(s.p, 1);
    } else {
      drawSource({ lat: e.lat, lon: e.lon, city: e.city, country: e.country, cc: e.cc, n: 1, ips: 1, top: e.ip });
    }
    refreshCountries();
  }

  function feedRow(e) {
    const a = document.createElement("a");
    a.className = `ev new ${tone(e) === "bad" ? "ok" : ""}`;
    a.href = e.kind === "file" ? `/file/${e.ref}` : e.ref ? `/session/${e.ref}` : `/attacker/${encodeURIComponent(e.ip)}`;
    a.title = `${where(e)} → ${data.target ? data.target.label : "honeypot"} · ${KIND[e.kind]} · ${e.detail}`;
    a.innerHTML = `<span class="t">${esc(e.ts.slice(11, 19))}</span><span class="k">${esc(e.cc)}</span>
      <span class="d"><b>${esc(e.ip)}</b> ${esc(e.city || e.country)} → ${esc(data.target ? data.target.label : "honeypot")} · ${esc(e.detail)}</span>`;
    if (feed.querySelector(".empty")) feed.replaceChildren();
    feed.prepend(a);
    [...feed.children].slice(14).forEach((n) => n.remove());
  }

  function show(e) {
    const xy = proj([e.lon, e.lat]);
    if (!xy) return;
    const cls = tone(e);
    grow(e);
    if (!document.hidden && onScreen) {  // pas d'animation invisible
      pulse(xy, cls);
      if (target) shot(xy, cls);
    }
    feedRow(e);
    seen.push(Date.now());
  }

  function rate() {
    const cut = Date.now() - 60000;
    while (seen.length && seen[0] < cut) seen.shift();
    rateEl.textContent = seen.length ? `● ${seen.length} attaques / min` : "en attente d'attaques";
  }

  async function poll() {
    if (document.hidden) return;  // onglet masqué : pas de requêtes inutiles
    try {
      const r = await fetch(`/api/map/live?since=${encodeURIComponent(since)}`);
      const j = await r.json();
      if (j.last) since = j.last;
      const evs = j.events.slice().reverse();  // on étale le lot : les attaques arrivent une à une
      evs.forEach((e, i) => setTimeout(() => show(e), (i * 2800) / Math.max(evs.length, 1)));
    } catch (_) { /* hors ligne : on réessaie */ }
    rate();
  }
})();
