// AWDPI 支持中心, support.awdpi.org. Pages: #/ (home), #/<article>, #/search/<words>.
// Everyone may read public.json. The other articles come from awdpi-support after signing in to the UK tenant. Somebody
// who cannot sign in must always get as far as the public ones, so nothing here ever forces a sign-in: opening the site
// asks Microsoft silently (prompt=none) once per tab, and only a click on 「登录」 opens Microsoft's page.
"use strict";
(() => {
  const root = document.getElementById("app"); const main = document.getElementById("main"); const acts = document.getElementById("acts");
  const find = document.getElementById("find"); const findBox = document.getElementById("findBox");
  const CFG = { client: root.dataset.client, scope: `api://${root.dataset.apiClient}/access_as_user openid profile offline_access`, api: root.dataset.api, redirect: `${location.origin}/` };
  const AUTH = `https://login.microsoftonline.com/${root.dataset.tenant}/oauth2/v2.0`;
  const DESK = "https://awdpi.org/desk/";
  let DATA = { groups: [], roles: [], articles: [] }; let FULL = false; let NOTE = ""; let ROLE = "";

  const el = (tag, attrs, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) { if (v == null || v === false) continue; if (k.startsWith("on")) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v === true ? "" : v); }
    for (const c of kids.flat()) if (c != null && c !== false) n.append(c);
    return n;
  };
  const ses = { get: (k) => { try { return sessionStorage.getItem(k); } catch { return null; } }, set: (k, v) => { try { sessionStorage.setItem(k, v); } catch { /* storage blocked */ } }, del: (k) => { try { sessionStorage.removeItem(k); } catch { /* storage blocked */ } } };
  const last = { get: () => { try { return localStorage.getItem("awdpi.account") || ""; } catch { return ""; } }, set: (v) => { try { if (v) localStorage.setItem("awdpi.account", v); else localStorage.removeItem("awdpi.account"); } catch { /* storage blocked */ } } };
  const json = (s) => { try { return JSON.parse(s || "null"); } catch { return null; } };

  // ------------------------------------------------------------ sign-in
  const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const rand = (n) => b64u(crypto.getRandomValues(new Uint8Array(n)));
  async function login({ silent = false, pick = false } = {}) {
    const verifier = rand(48); const state = rand(16);
    const challenge = b64u(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
    ses.set("sup.pkce", JSON.stringify({ verifier, state, silent, back: location.hash || "#/" }));
    const hint = last.get();
    location.assign(`${AUTH}/authorize?${new URLSearchParams({ client_id: CFG.client, response_type: "code", redirect_uri: CFG.redirect, response_mode: "query", scope: CFG.scope, code_challenge: challenge, code_challenge_method: "S256", state,
      ...(silent ? { prompt: "none", ...(hint ? { login_hint: hint } : {}) } : hint && !pick ? { login_hint: hint } : { prompt: "select_account" }) })}`);
    return new Promise(() => {});
  }
  async function tokenCall(params) {
    const r = await fetch(`${AUTH}/token`, { method: "POST", body: new URLSearchParams({ client_id: CFG.client, scope: CFG.scope, ...params }) });
    const j = await r.json().catch(() => ({})); if (!j.access_token) throw new Error(j.error || "token");
    let c = {}; try { c = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(j.id_token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")), (x) => x.charCodeAt(0)))); } catch { /* no name then */ }
    const t = { access: j.access_token, refresh: j.refresh_token, exp: Date.now() + (Number(j.expires_in) - 120) * 1000, user: c.preferred_username || "" };
    ses.set("sup.tok", JSON.stringify(t)); last.set(t.user); return t;
  }
  // Back from Microsoft. true = signed in; false = nothing to do, or it did not work (then NOTE says so, unless it was the silent try).
  async function handleRedirect() {
    const q = new URLSearchParams(location.search); if (!q.has("code") && !q.has("error")) return false;
    const s = json(ses.get("sup.pkce")); ses.del("sup.pkce"); history.replaceState(null, "", `/${s?.back || "#/"}`);
    if (q.has("error") || !s || s.state !== q.get("state")) { if (!s?.silent) NOTE = "没有登录成功，请再试一次。"; return false; }
    try { await tokenCall({ grant_type: "authorization_code", code: q.get("code"), redirect_uri: CFG.redirect, code_verifier: s.verifier }); return true; } catch { if (!s.silent) NOTE = "没有登录成功，请再试一次。"; return false; }
  }
  async function token() {
    const t = json(ses.get("sup.tok")); if (!t) return ""; if (t.exp > Date.now()) return t.access;
    if (t.refresh) { try { return (await tokenCall({ grant_type: "refresh_token", refresh_token: t.refresh })).access; } catch { /* sign in again */ } }
    ses.del("sup.tok"); return "";
  }
  function logout() { ses.del("sup.tok"); ses.set("sup.tried", "1"); last.set(""); location.assign(`${AUTH}/logout?post_logout_redirect_uri=${encodeURIComponent(CFG.redirect)}`); }

  // ------------------------------------------------------------ articles
  async function loadAll() {
    const t = await token(); if (!t) return;
    try {
      const r = await fetch(`${CFG.api}/v1/articles`, { headers: { authorization: `Bearer ${t}` } });
      if (r.status === 401 || r.status === 403) { ses.del("sup.tok"); NOTE = "登录已过期，请重新登录。"; return; }
      if (!r.ok) throw new Error(String(r.status));
      DATA = await r.json(); FULL = true; NOTE = "";
    } catch { NOTE = "其他文章暂时打不开，请稍后刷新。"; }
  }
  // Pictures. Those of the public articles are files of the site; the others come from the backend with the sign-in, one by
  // one as they are scrolled to. Kept until the tab closes.
  const PIC = new Map();
  function picture(name) {
    const p = DATA.pics?.[name]; if (!p) return Promise.reject(new Error("no picture"));
    if (p.public) return Promise.resolve(`/pics/${name}.webp?v=${p.v}`);
    if (!PIC.has(name)) PIC.set(name, token().then((t) => fetch(`${CFG.api}/v1/pics/${name}?v=${p.v}`, { headers: { authorization: `Bearer ${t}` } })).then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.blob(); }).then((b) => URL.createObjectURL(b)).catch((e) => { PIC.delete(name); throw e; }));
    return PIC.get(name);
  }
  const near = new IntersectionObserver((es) => { for (const e of es) if (e.isIntersecting) { near.unobserve(e.target); load(e.target); } }, { rootMargin: "600px 0px" });
  function load(img) { picture(img.dataset.pic).then((u) => { img.src = u; }, () => { const f = img.closest("figure"); f.classList.add("lost"); f.querySelector("figcaption").textContent = `图片没有打开：${img.alt}`; }); }
  const zoom = el("dialog", { class: "zoom", "aria-label": "图片", onclick: () => zoom.close() }, el("img", { alt: "" }), el("button", { class: "btn", type: "button" }, "关闭")); document.body.append(zoom);
  function pictures(root) {
    for (const img of root.querySelectorAll("img[data-pic]")) { near.observe(img); img.closest("button").addEventListener("click", () => { if (!img.src) return; const z = zoom.querySelector("img"); z.src = img.src; z.alt = img.alt; z.width = img.width; z.style.setProperty("--w", `${img.getAttribute("width")}px`); zoom.showModal(); }); }
  }
  const textOf = (a) => (a.text ??= new DOMParser().parseFromString(a.html.replace(/<\/(p|li|h2|h3|td|th|b|small)>/g, "$& "), "text/html").body.textContent.replace(/\s+/g, " "));
  function search(q) {
    const words = q.toLowerCase().split(/[\s，,、]+/).filter(Boolean); if (!words.length) return [];
    return DATA.articles.map((a, i) => {
      let n = 0;
      for (const w of words) { const s = (a.title.toLowerCase().includes(w) ? 20 : 0) + (a.words.toLowerCase().includes(w) ? 10 : 0) + (a.lead.toLowerCase().includes(w) ? 5 : 0) + (textOf(a).toLowerCase().includes(w) ? 2 : 0); if (!s) return null; n += s; }
      return { a, n, i };
    }).filter(Boolean).sort((x, y) => y.n - x.n || x.i - y.i).map((x) => x.a);
  }
  // The place in the text where the word is, else what the article is about.
  function excerpt(a, q) {
    const w = q.toLowerCase().split(/[\s，,、]+/).filter(Boolean)[0]; const t = textOf(a); const i = t.toLowerCase().indexOf(w);
    if (i < 0 || a.lead.toLowerCase().includes(w)) return [a.lead];
    const from = Math.max(0, i - 24); return [from ? "……" : "", t.slice(from, i), el("mark", null, t.slice(i, i + w.length)), t.slice(i + w.length, i + 60), "……"];
  }

  // ------------------------------------------------------------ pages
  const signInBtn = (text = "登录", cls = "btn") => el("button", { class: cls, type: "button", onclick: () => login() }, text);
  function drawBar(home) {
    find.hidden = home; if (home) findBox.value = "";
    acts.replaceChildren(...[FULL ? el("button", { class: "plain", type: "button", onclick: logout }, "退出") : signInBtn("登录", "plain"), el("a", { class: "btn line", href: DESK }, "打开工作台")]);
  }
  const show = (title, ...nodes) => { document.title = title ? `${title} | AWDPI 支持中心` : "支持中心 | AWDPI"; main.replaceChildren(...nodes.filter(Boolean)); };
  const noteLine = () => (NOTE ? el("p", { class: "msg", role: "status" }, NOTE) : null);
  const foot = () => el("footer", { class: "foot" }, el("span", null, "没找到？ ", el("a", { href: `${DESK}#/requests/new/it` }, "联系 IT 支持")), el("span", null, "登不进工作台： ", el("a", { href: "mailto:it@hq.awdpi.org" }, "it@hq.awdpi.org")));
  // The site is for AWDPI's own people. Somebody looking for help who ends up here is shown the way at once.
  const helpLine = () => el("p", { class: "seek" }, "这里是 AWDPI 成员的使用说明。如果你在寻求帮助，请到 ", el("a", { href: "https://awdpi.org/zh-cn/get-help/" }, "寻求帮助"), "。");

  function pageHome() {
    drawBar(true);
    const box = el("input", { type: "search", id: "homeBox", placeholder: "搜索，例如：报销、换手机、志愿时长", "aria-label": "搜索", autocomplete: "off" });
    const list = el("div");
    const draw = () => {
      if (box.value.trim()) { list.replaceChildren(results(box.value.trim())); return; }
      const mine = DATA.articles.filter((a) => !ROLE || a.for.includes(ROLE));
      const chips = FULL ? el("div", { class: "who", role: "group", "aria-label": "按身份看" }, el("span", null, "按身份看"), [["", "全部"], ...DATA.roles.filter(([k]) => DATA.articles.some((a) => a.for.includes(k)))].map(([k, name]) => el("button", { type: "button", "aria-pressed": String(ROLE === k), onclick: () => { ROLE = k; draw(); } }, name))) : null;
      list.replaceChildren(...[chips,
        el("div", { class: "cols" }, DATA.groups.map(([g, name]) => { const xs = mine.filter((a) => a.group === g); return xs.length ? el("section", { class: "grp" }, el("h2", null, name), el("ul", null, xs.map((a) => el("li", null, el("a", { href: `#/${a.slug}` }, a.title))))) : null; })),
        FULL ? null : el("div", { class: "more" }, el("p", null, "其余文章登录后可以看：申请审批、文件存放、招募和离任流程等。"), signInBtn("用 AWDPI 账号登录"))].filter(Boolean));
    };
    box.addEventListener("input", draw);
    box.addEventListener("keydown", (e) => { if (e.key === "Enter") { const x = search(box.value)[0]; if (x) location.hash = `#/${x.slug}`; } });
    draw();
    show("", el("section", { class: "hero" }, el("h1", null, "支持中心"), box, noteLine(), FULL ? null : helpLine()), list, foot());
  }
  function results(q) {
    const xs = search(q);
    return el("section", { class: "found" }, el("h2", null, xs.length ? `${xs.length} 篇` : "没有找到"),
      xs.length ? el("ul", null, xs.map((a) => el("li", null, el("a", { href: `#/${a.slug}` }, a.title), el("p", null, ...excerpt(a, q))))) : el("p", null, FULL ? "换一个词试试，或联系 IT 支持。" : "登录后可以搜索全部文章。"));
  }
  function pageSearch(q) { drawBar(false); if (findBox.value !== q) findBox.value = q; show(`搜索：${q}`, el("div", { class: "wide" }, results(q)), foot()); }

  function pageArticle(slug) {
    const a = DATA.articles.find((x) => x.slug === slug);
    if (!a) {
      drawBar(false);
      show(FULL ? "没有这篇文章" : "登录后查看", el("div", { class: "wide" }, el("h1", null, FULL ? "没有这篇文章" : "登录后查看"), noteLine(), el("p", null, FULL ? "地址可能写错了，或者文章已经改名。" : "这篇文章只给 AWDPI 成员看。"),
        FULL ? el("a", { class: "btn", href: "#/" }, "回到首页") : signInBtn("用 AWDPI 账号登录"), FULL ? null : el("p", { class: "after" }, "登不进去？看 ", el("a", { href: "#/cannot-sign-in" }, "忘记密码、登不进去"), "。")), foot());
      return;
    }
    drawBar(false); findBox.value = "";
    const group = DATA.groups.find(([g]) => g === a.group)[1]; const same = DATA.articles.filter((x) => x.group === a.group);
    const body = el("div", { class: "text" }); body.innerHTML = a.html; // our own articles, built by render.mjs
    pictures(body);
    const jump = (i) => (e) => { e.preventDefault(); const h = body.querySelector(`#s${i + 1}`); h.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" }); h.setAttribute("tabindex", "-1"); h.focus({ preventScroll: true }); };
    show(a.title, el("div", { class: "art" },
      el("nav", { class: "left", "aria-label": group }, el("p", null, group), same.map((x) => el("a", { href: `#/${x.slug}`, "aria-current": x === a ? "page" : null }, x.title))),
      el("article", { class: "body" }, el("p", { class: "crumb" }, el("a", { href: "#/" }, "支持中心"), " / ", group), el("h1", null, a.title), el("p", { class: "lead" }, a.lead),
        a.go ? el("a", { class: "btn", href: a.go[1], ...(a.go[1].startsWith("https://awdpi.org") ? {} : { target: "_blank", rel: "noopener" }) }, a.go[0]) : null, body,
        el("p", { class: "meta" }, `内容由${a.owner}负责，${a.checked} 核对`)),
      a.toc.length > 1 ? el("nav", { class: "toc", "aria-label": "本页内容" }, el("p", null, "本页内容"), a.toc.map((t, i) => el("a", { href: `#/${a.slug}`, onclick: jump(i) }, t))) : null), foot());
  }

  function route() {
    const h = decodeURIComponent(location.hash.replace(/^#\/?/, ""));
    if (!h) pageHome(); else if (h.startsWith("search/")) pageSearch(h.slice(7)); else pageArticle(h);
    scrollTo(0, 0);
  }
  find.addEventListener("submit", (e) => { e.preventDefault(); const q = findBox.value.trim(); if (q) location.hash = `#/search/${encodeURIComponent(q)}`; });
  document.querySelector(".skip").addEventListener("click", (e) => { e.preventDefault(); main.focus(); });
  addEventListener("hashchange", route);

  (async () => {
    const back = await handleRedirect(); const open = fetch("/public.json").then((r) => r.json()).catch(() => null);
    if (!back && !json(ses.get("sup.tok")) && !ses.get("sup.tried")) {
      // Known on this device: asked at once. Not known: only when an article is wanted that needs it, as from 「说明」 on the
      // workbench; Microsoft then answers for the one account that is signed in, if there is just one.
      const slug = location.hash.replace(/^#\/?/, ""); const locked = /^[a-z0-9-]+$/.test(slug) && !(await open)?.articles.some((a) => a.slug === slug);
      if (last.get() || locked) { ses.set("sup.tried", "1"); await login({ silent: true }); }
    }
    ses.set("sup.tried", "1");
    const [pub] = await Promise.all([open, loadAll()]);
    if (!FULL && pub) DATA = pub;
    route();
  })();
})();
