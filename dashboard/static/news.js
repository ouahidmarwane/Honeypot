/* Veille cyber : fil type « chat » (entreprise + logo, nature de l'attaque, pays), détail au clic,
   et publication des incidents vers la carte (événement « hp:incidents »). */
(() => {
  "use strict";
  const chat = document.getElementById("news-chat");
  if (!chat) return;
  const typing = document.getElementById("news-typing");
  const meta = document.getElementById("news-meta");
  chat.parentNode.insertBefore(typing, chat);

  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const safeUrl = (u) => /^https?:\/\//i.test(u || "") ? u : "#";
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const byId = new Map();
  const queue = [];
  let filter = "", first = true, draining = false;

  /* ------------------------------------------------------- utilitaires d'affichage */
  function ago(ts) {
    const s = Math.max(0, (Date.now() - Date.parse(ts)) / 1000);
    if (s < 60) return "à l'instant";
    if (s < 3600) return `il y a ${Math.floor(s / 60)} min`;
    if (s < 86400) return `il y a ${Math.floor(s / 3600)} h`;
    if (s < 86400 * 45) return `il y a ${Math.floor(s / 86400)} j`;
    return new Date(ts).toLocaleDateString("fr-FR", { day: "numeric", month: "short", year: "numeric" });
  }
  const longDate = (ts) => new Date(ts).toLocaleDateString("fr-FR", { weekday: "long", day: "numeric", month: "long", year: "numeric" });
  function hue(name) { let h = 0; for (const c of name) h = (h * 31 + c.charCodeAt(0)) % 360; return h; }
  const initials = (name) => name.replace(/[^\p{L}\p{N}\s&-]/gu, "").split(/[\s-]+/).filter(Boolean).slice(0, 2).map((w) => w[0]).join("").toUpperCase() || "?";
  // article sans organisation nommée : on affiche la source (le média) plutôt que « non identifiée »
  const hasOrg = (it) => Boolean(it.org?.name || it.victim || it.product);
  const orgName = (it) => it.org?.name || it.victim || it.product || it.source;

  function logo(it, size) {
    const name = orgName(it);
    const fallback = `<span class="logo-fb" style="--h: ${hue(name)}">${esc(initials(name))}</span>`;
    if (!it.org?.domain) return `<span class="logo s${size}">${fallback}</span>`;
    // logo via le service public de favicons de Google ; repli sur les initiales s'il n'existe pas
    const src = `https://www.google.com/s2/favicons?domain=${encodeURIComponent(it.org.domain)}&sz=${size * 2}`;
    return `<span class="logo s${size}">${fallback}<img data-logo src="${src}" alt="" loading="lazy" referrerpolicy="no-referrer"></span>`;
  }
  function flag(c) {
    if (!c) return "";
    return `<img class="flag" data-flag src="https://flagcdn.com/w40/${esc(c.cc.toLowerCase())}.png" alt="" loading="lazy" referrerpolicy="no-referrer">`;
  }
  // un seul écouteur (load/error ne remontent pas : phase de capture) au lieu d'attributs onload/onerror,
  // interdits par la Content-Security-Policy du dashboard
  document.addEventListener("load", (e) => {
    const img = e.target;
    if (img instanceof HTMLImageElement && img.hasAttribute("data-logo")) {
      if (img.naturalWidth > 16) img.classList.add("ok"); else img.remove();  // 16 px = icône générique : on garde les initiales
    }
  }, true);
  document.addEventListener("error", (e) => {
    const img = e.target;
    if (img instanceof HTMLImageElement && (img.hasAttribute("data-logo") || img.hasAttribute("data-flag"))) img.remove();
  }, true);
  const chips = (it) => it.types.map((t) => `<span class="chip t-${esc(t.k)}">${esc(t.label)}</span>`).join("");

  /* ------------------------------------------------------- carte d'un incident */
  function matches(it, f) {
    if (!f) return true;
    if (f === "critical") return it.severity === "critical";
    if (f === "CERT-FR") return it.source === "CERT-FR";
    if (f === "archive") return it.archive;
    if (f === "live") return !it.archive;
    return it.types.some((t) => t.k === f);
  }

  function card(it) {
    const el = document.createElement("article");
    el.className = `msg sev-${it.severity}${it.archive ? " archive" : ""}`;
    el.dataset.id = it.id;
    el.tabIndex = 0;
    el.setAttribute("role", "button");
    el.setAttribute("aria-label", `${orgName(it)} : ${it.title}`);
    const where = it.country ? `<span class="where">${flag(it.country)}${esc(it.country.name)}</span>` : "";
    el.innerHTML = `
      ${logo(it, 20)}
      <div class="body">
        <div class="who">
          <b class="org">${esc(orgName(it))}</b>
          ${it.org?.role && it.org.role !== "Victime" ? `<span class="role">${esc(it.org.role.toLowerCase())}</span>` : ""}
          ${where}
          <time datetime="${esc(it.ts)}">${ago(it.ts)}</time>
        </div>
        <div class="chips">${it.severity === "critical" ? '<span class="sev">critique</span>' : ""}${chips(it)}</div>
        <p class="title">${esc(it.title)}</p>
        <div class="src">${it.archive ? "Archive · incident documenté" : hasOrg(it) ? esc(it.source) : "aucune organisation citée"}${it.cves.length ? ` · ${esc(it.cves.join(", "))}` : ""}</div>
      </div>`;
    el.hidden = !matches(it, filter);
    return el;
  }

  function add(it, animate) {
    byId.set(it.id, it);
    const el = card(it);
    if (animate) el.classList.add("new");
    // l'actualité est triée par date : un article récent passe au-dessus des archives
    const after = [...chat.querySelectorAll(".msg")].find((m) => byId.get(m.dataset.id)?.ts < it.ts);
    chat.insertBefore(el, after || null);
    [...chat.querySelectorAll(".msg")].slice(150).forEach((n) => n.remove());
  }

  /* ------------------------------------------------------- détail */
  const ADVICE = {
    ransomware: "Sauvegardes hors ligne testées, double authentification sur tous les accès distants, EDR et segmentation du réseau.",
    leak: "Chiffrer les données sensibles, limiter les accès, surveiller les exports massifs et prévenir les personnes concernées (RGPD : 72 h pour notifier la CNIL).",
    vuln: "Appliquer le correctif de l'éditeur en priorité, ou isoler l'équipement exposé en attendant ; rechercher des traces de compromission.",
    ddos: "Protection anti-DDoS chez l'hébergeur ou un CDN, limitation de débit et plan de continuité.",
    phishing: "Sensibiliser les équipes, double authentification résistante à l'hameçonnage (FIDO2), procédure de vérification pour le support informatique.",
    malware: "EDR à jour, blocage des exécutables dans les dossiers temporaires, filtrage des pièces jointes.",
    apt: "Journalisation centralisée, chasse aux menaces, durcissement des comptes à privilèges et des équipements de bordure.",
    supply: "Inventaire des logiciels tiers, vérification de l'intégrité des mises à jour, moindre privilège pour les outils d'administration.",
    attack: "Isoler les systèmes touchés, préserver les preuves, réinitialiser les identifiants et suivre le guide de réponse à incident de l'ANSSI.",
  };

  function open(id) {
    const it = byId.get(id);
    if (!it) return;
    const drawer = document.getElementById("drawer"), veil = document.getElementById("veil");
    document.getElementById("drawer-title").innerHTML = `<span class="drawer-org">${logo(it, 28)}<span>${esc(orgName(it))}</span></span>`;
    const d = it.details || {};
    const row = (k, v) => v ? `<dt>${k}</dt><dd>${v}</dd>` : "";
    const advice = [...new Set(it.types.map((t) => ADVICE[t.k]).filter(Boolean))];
    document.getElementById("drawer-body").innerHTML = `
      <div class="chips" style="margin-bottom: 14px">${it.severity === "critical" ? '<span class="sev">critique</span>' : ""}${chips(it)}</div>
      <h4 class="inc-title">${esc(it.title)}</h4>
      ${it.summary ? `<p class="inc-sum">${esc(it.summary)}</p>` : ""}
      <dl class="kv inc-kv">
        ${hasOrg(it) ? row("Organisation", esc(orgName(it)) + (it.org?.role ? ` <span class="muted">(${esc(it.org.role.toLowerCase())})</span>` : "")) : ""}
        ${row("Secteur", esc(d.sector))}
        ${row("Où", it.country ? `${flag(it.country)} ${esc(it.country.name)}${it.archive || it.country.precise ? "" : ' <span class="muted">(pays cité dans l\'article)</span>'}` : '<span class="muted">non précisé</span>')}
        ${row("Quand", esc(longDate(it.ts)))}
        ${row("Nature", esc(it.types.map((t) => t.label).join(", ")))}
        ${row("Attaquant", esc(d.actor))}
        ${row("Mode opératoire", esc(d.vector))}
        ${row("Impact", esc(d.impact))}
        ${row("Produit vulnérable", esc(it.product))}
        ${row("Failles (CVE)", it.cves.map((c) => `<a class="chip cve" href="https://www.cve.org/CVERecord?id=${esc(c)}" target="_blank" rel="noopener noreferrer">${esc(c)}</a>`).join(" "))}
        ${row("Source", it.archive ? "Incident historique documenté publiquement" : esc(it.source))}
      </dl>
      ${advice.length ? `<h4 class="sec inc-h">Comment s'en protéger</h4><ul class="inc-advice">${advice.map((a) => `<li>${esc(a)}</li>`).join("")}</ul>` : ""}
      <div class="inc-actions">
        <a class="btn primary" href="${esc(safeUrl(it.link))}" target="_blank" rel="noopener noreferrer">${it.archive ? "En savoir plus (Wikipédia)" : "Lire l'article"}</a>
        ${it.country ? '<button class="btn" type="button" data-locate>Voir sur la carte</button>' : ""}
      </div>
      ${it.archive ? "" : '<p class="muted inc-note">Organisation, pays et nature déduits automatiquement du titre et du résumé : à vérifier dans l\'article.</p>'}`;
    document.querySelector("[data-locate]")?.addEventListener("click", () => {
      drawer.classList.remove("on"); veil.classList.remove("on");
      window.dispatchEvent(new CustomEvent("hp:locate", { detail: it }));
    });
    drawer.classList.add("on"); veil.classList.add("on");
  }
  window.hpOpenIncident = open;

  chat.addEventListener("click", (e) => { const m = e.target.closest(".msg"); if (m) open(m.dataset.id); });
  chat.addEventListener("keydown", (e) => { const m = e.target.closest(".msg"); if (m && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); open(m.dataset.id); } });

  /* ------------------------------------------------------- arrivée en direct */
  async function drain() {
    if (draining) return;
    draining = true;
    while (queue.length) {
      const it = queue.shift();
      if (!reduce) {
        typing.hidden = false;
        typing.querySelector("span").textContent = `${it.source} publie…`;
        await new Promise((r) => setTimeout(r, 1300));
      }
      typing.hidden = true;
      add(it, true);
      publish();
      await new Promise((r) => setTimeout(r, reduce ? 0 : 1500));
    }
    draining = false;
  }

  function publish() {
    window.hpIncidents = [...byId.values()];
    window.dispatchEvent(new CustomEvent("hp:incidents", { detail: window.hpIncidents }));
  }

  function status(j) {
    const live = j.items.filter((i) => !i.archive);
    const errs = Object.keys(j.errors || {});
    const sources = new Set(live.map((i) => i.source)).size;
    const archives = j.items.length - live.length;
    if (!j.enabled) meta.textContent = `actualité désactivée · ${archives} incidents historiques`;
    else if (j.loading) meta.textContent = "connexion aux sources…";
    else meta.textContent = `${live.length} articles · ${sources} sources${j.fetched ? " · maj " + ago(j.fetched) : ""} · ${archives} archives${errs.length ? ` · ${errs.length} source(s) indisponible(s)` : ""}`;
    meta.title = errs.length ? "Sources en échec :\n" + errs.map((k) => `${k} : ${j.errors[k]}`).join("\n") : "";
  }

  async function poll() {
    let j;
    try {
      j = await (await fetch("/api/news")).json();
    } catch (_) {
      meta.textContent = "hors ligne, nouvel essai…";
      return setTimeout(poll, 15000);
    }
    status(j);
    const fresh = j.items.filter((i) => !byId.has(i.id));
    if (first) {
      chat.replaceChildren();
      fresh.slice().reverse().forEach((i) => add(i, false));
      first = false;
      publish();
    } else {
      fresh.forEach((i) => byId.set(i.id, i));  // réservé : évite un double ajout pendant l'animation
      queue.push(...fresh.reverse());
      drain();
    }
    if (j.enabled) setTimeout(poll, j.loading ? 4000 : 60000);
  }

  document.querySelector(".news-filter")?.addEventListener("click", (e) => {
    const a = e.target.closest("[data-nf]");
    if (!a) return;
    e.preventDefault();
    filter = a.dataset.nf;
    a.parentNode.querySelectorAll("a").forEach((n) => n.classList.toggle("on", n === a));
    chat.querySelectorAll(".msg").forEach((m) => { m.hidden = !matches(byId.get(m.dataset.id), filter); });
  });

  setInterval(() => chat.querySelectorAll("time").forEach((t) => { t.textContent = ago(t.getAttribute("datetime")); }), 30000);
  poll();
})();
