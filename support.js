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
  // Chinese or English: ?lang=en|zh (the workbench adds it), else what was chosen here before, else Chinese.
  const LANG = (() => { let l = "zh"; try { const q = new URLSearchParams(location.search).get("lang"); if (q === "en" || q === "zh") { localStorage.setItem("awdpi.lang", q); history.replaceState(null, "", `/${location.hash}`); } l = localStorage.getItem("awdpi.lang") === "en" ? "en" : "zh"; } catch { /* storage blocked: Chinese */ } return l; })();
  const EN = LANG === "en"; const t = (zh, en) => (EN ? en : zh); document.documentElement.lang = EN ? "en" : "zh-CN";
  const local = (d) => (!EN ? d : { ...d, groups: d.groups.map(([k, n, e]) => [k, e || n]), roles: d.roles.map(([k, n, e]) => [k, e || n]), articles: d.articles.map((a) => ({ ...a, ...(a.en || { zhOnly: true }), owner: d.owners?.[a.owner] || a.owner })) });
  const otherLang = () => el("button", { class: "plain", type: "button", lang: EN ? "zh-CN" : "en", onclick: () => { try { localStorage.setItem("awdpi.lang", EN ? "zh" : "en"); } catch { /* storage blocked */ } location.reload(); } }, EN ? "中文" : "English");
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
    const k = { access: j.access_token, refresh: j.refresh_token, exp: Date.now() + (Number(j.expires_in) - 120) * 1000, user: c.preferred_username || "" };
    ses.set("sup.tok", JSON.stringify(k)); last.set(k.user); return k;
  }
  // Back from Microsoft. true = signed in; false = nothing to do, or it did not work (then NOTE says so, unless it was the silent try).
  async function handleRedirect() {
    const q = new URLSearchParams(location.search); if (!q.has("code") && !q.has("error")) return false;
    const s = json(ses.get("sup.pkce")); ses.del("sup.pkce"); history.replaceState(null, "", `/${s?.back || "#/"}`);
    if (q.has("error") || !s || s.state !== q.get("state")) { if (!s?.silent) NOTE = t("没有登录成功，请再试一次。", "Sign-in did not work. Please try again."); return false; }
    try { await tokenCall({ grant_type: "authorization_code", code: q.get("code"), redirect_uri: CFG.redirect, code_verifier: s.verifier }); return true; } catch { if (!s.silent) NOTE = t("没有登录成功，请再试一次。", "Sign-in did not work. Please try again."); return false; }
  }
  async function token() {
    const k = json(ses.get("sup.tok")); if (!k) return ""; if (k.exp > Date.now()) return k.access;
    if (k.refresh) { try { return (await tokenCall({ grant_type: "refresh_token", refresh_token: k.refresh })).access; } catch { /* sign in again */ } }
    ses.del("sup.tok"); return "";
  }
  function logout() { ses.del("sup.tok"); ses.set("sup.tried", "1"); last.set(""); location.assign(`${AUTH}/logout?post_logout_redirect_uri=${encodeURIComponent(CFG.redirect)}`); }

  // ------------------------------------------------------------ articles
  async function loadAll() {
    const key = await token(); if (!key) return;
    try {
      const r = await fetch(`${CFG.api}/v1/articles`, { headers: { authorization: `Bearer ${key}` } });
      if (r.status === 401 || r.status === 403) { ses.del("sup.tok"); NOTE = t("登录已过期，请重新登录。", "Your sign-in has expired. Please sign in again."); return; }
      if (!r.ok) throw new Error(String(r.status));
      DATA = local(await r.json()); FULL = true; NOTE = "";
    } catch { NOTE = t("其他文章暂时打不开，请稍后刷新。", "The other articles cannot be opened just now. Please refresh in a moment."); }
  }
  // Pictures. Those of the public articles are files of the site; the others come from the backend with the sign-in, one by
  // one as they are scrolled to. Kept until the tab closes.
  const PIC = new Map();
  function picture(name) {
    const p = DATA.pics?.[name]; if (!p) return Promise.reject(new Error("no picture"));
    if (p.public) return Promise.resolve(`/pics/${name}.webp?v=${p.v}`);
    if (!PIC.has(name)) PIC.set(name, token().then((key) => fetch(`${CFG.api}/v1/pics/${name}?v=${p.v}`, { headers: { authorization: `Bearer ${key}` } })).then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.blob(); }).then((b) => URL.createObjectURL(b)).catch((e) => { PIC.delete(name); throw e; }));
    return PIC.get(name);
  }
  const near = new IntersectionObserver((es) => { for (const e of es) if (e.isIntersecting) { near.unobserve(e.target); load(e.target); } }, { rootMargin: "600px 0px" });
  function load(img) { picture(img.dataset.pic).then((u) => { img.src = u; }, () => { const f = img.closest("figure"); f.classList.add("lost"); f.querySelector("figcaption").textContent = t(`图片没有打开：${img.alt}`, `The picture did not open: ${img.alt}`); }); }
  const zoom = el("dialog", { class: "zoom", "aria-label": t("图片", "Picture"), onclick: () => zoom.close() }, el("img", { alt: "" }), el("button", { class: "btn", type: "button" }, t("关闭", "Close"))); document.body.append(zoom);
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
    const w = q.toLowerCase().split(/[\s，,、]+/).filter(Boolean)[0]; const all = textOf(a); const i = all.toLowerCase().indexOf(w);
    if (i < 0 || a.lead.toLowerCase().includes(w)) return [a.lead];
    const from = Math.max(0, i - (EN ? 50 : 24)); return [from ? t("……", "… ") : "", all.slice(from, i), el("mark", null, all.slice(i, i + w.length)), all.slice(i + w.length, i + (EN ? 110 : 60)), t("……", " …")];
  }

  // ------------------------------------------------------------ pages
  const signInBtn = (text = t("登录", "Sign in"), cls = "btn") => el("button", { class: cls, type: "button", onclick: () => login() }, text);
  function drawBar(home) {
    find.hidden = home; if (home) findBox.value = "";
    acts.replaceChildren(...[otherLang(), FULL ? el("button", { class: "plain", type: "button", onclick: logout }, t("退出", "Sign out")) : signInBtn(t("登录", "Sign in"), "plain"), el("a", { class: "btn line", href: DESK }, t("打开工作台", "Open the Workbench"))]);
  }
  const show = (title, ...nodes) => { document.title = title ? `${title} | ${t("AWDPI 支持中心", "AWDPI Support Centre")}` : t("支持中心 | AWDPI", "Support Centre | AWDPI"); main.replaceChildren(...nodes.filter(Boolean)); };
  const noteLine = () => (NOTE ? el("p", { class: "msg", role: "status" }, NOTE) : null);
  const foot = () => el("footer", { class: "foot" }, el("span", null, t("没找到？ ", "Not found? "), el("a", { href: `${DESK}#/requests/new/it` }, t("联系 IT 支持", "Ask IT support"))), el("span", null, t("登不进工作台： ", "Cannot sign in to the Workbench: "), el("a", { href: "mailto:it@hq.awdpi.org" }, "it@hq.awdpi.org")));
  // The site is for AWDPI's own people. Somebody looking for help who ends up here is shown the way at once.
  const helpLine = () => el("p", { class: "seek" }, t("这里是 AWDPI 成员的使用说明。如果你在寻求帮助，请到 ", "These are instructions for AWDPI's own members. If you are looking for help yourself, go to "), el("a", { href: t("https://awdpi.org/zh-cn/get-help/", "https://awdpi.org/get-help/") }, t("寻求帮助", "Get help")), t("。", "."));

  function pageHome() {
    drawBar(true);
    const box = el("input", { type: "search", id: "homeBox", placeholder: t("搜索，例如：报销、换手机、志愿时长", "Search, for example: expenses, new phone, volunteer hours"), "aria-label": t("搜索", "Search"), autocomplete: "off" });
    const list = el("div");
    const draw = () => {
      if (box.value.trim()) { list.replaceChildren(results(box.value.trim())); return; }
      const mine = DATA.articles.filter((a) => !ROLE || a.for.includes(ROLE));
      const chips = FULL ? el("div", { class: "who", role: "group", "aria-label": t("按身份看", "Show for") }, el("span", null, t("按身份看", "Show for")), [["", t("全部", "Everyone")], ...DATA.roles.filter(([k]) => DATA.articles.some((a) => a.for.includes(k)))].map(([k, name]) => el("button", { type: "button", "aria-pressed": String(ROLE === k), onclick: () => { ROLE = k; draw(); } }, name))) : null;
      list.replaceChildren(...[chips,
        el("div", { class: "cols" }, DATA.groups.map(([g, name]) => { const xs = mine.filter((a) => a.group === g); return xs.length ? el("section", { class: "grp" }, el("h2", null, name), el("ul", null, xs.map((a) => el("li", null, el("a", { href: `#/${a.slug}` }, a.title))))) : null; })),
        FULL ? null : el("div", { class: "more" }, el("p", null, t("其余文章登录后可以看：申请审批、文件存放、招募和离任流程等。", "Sign in to read the other articles: requests and approvals, where files go, recruitment, leaving and more.")), signInBtn(t("用 AWDPI 账号登录", "Sign in with your AWDPI account")))].filter(Boolean));
    };
    box.addEventListener("input", draw);
    box.addEventListener("keydown", (e) => { if (e.key === "Enter") { const x = search(box.value)[0]; if (x) location.hash = `#/${x.slug}`; } });
    draw();
    show("", el("section", { class: "hero" }, el("h1", null, t("支持中心", "Support Centre")), box, noteLine(), FULL ? null : helpLine()), list, foot());
  }
  function results(q) {
    const xs = search(q);
    return el("section", { class: "found" }, el("h2", null, xs.length ? t(`${xs.length} 篇`, `${xs.length} ${xs.length === 1 ? "article" : "articles"}`) : t("没有找到", "Nothing found")),
      xs.length ? el("ul", null, xs.map((a) => el("li", null, el("a", { href: `#/${a.slug}` }, a.title), el("p", null, ...excerpt(a, q))))) : el("p", null, FULL ? t("换一个词试试，或联系 IT 支持。", "Try another word, or ask IT support.") : t("登录后可以搜索全部文章。", "Sign in to search all articles.")));
  }
  function pageSearch(q) { drawBar(false); if (findBox.value !== q) findBox.value = q; show(t(`搜索：${q}`, `Search: ${q}`), el("div", { class: "wide" }, results(q)), foot()); }

  // 「没看懂」 (12-29): one line to whoever answers for the article. Goes by mail with the reader's name, so it needs the sign-in;
  // without it the reader is given the address of IT.
  function unclear(a) {
    const box = el("section", { class: "unclear" });
    const start = () => box.replaceChildren(el("button", { class: "btn line", type: "button", onclick: () => { form(); box.querySelector("textarea")?.focus(); } }, t("没看懂", "Something unclear?")));
    const form = () => {
      if (!FULL) { box.replaceChildren(el("p", null, t("写信给 ", "Write to "), el("a", { href: `mailto:it@hq.awdpi.org?subject=${encodeURIComponent(t(`没看懂：${a.title}`, `Unclear: ${a.title}`))}` }, "it@hq.awdpi.org"), t("，说说停在哪一步。", " and say where you got stuck."))); return; }
      const text = el("textarea", { id: "unclearText", rows: "3", maxlength: "1000" }); const msg = el("p", { class: "after", role: "status" });
      const send = el("button", { class: "btn", type: "button", onclick: async () => {
        if (!text.value.trim()) { msg.textContent = t("先写一句哪里没看懂。", "Write a line about what is unclear first."); text.focus(); return; }
        send.disabled = true; msg.textContent = t("正在发送……", "Sending…"); let r = null;
        try { r = await fetch(`${CFG.api}/v1/feedback`, { method: "POST", headers: { authorization: `Bearer ${await token()}`, "content-type": "application/json" }, body: JSON.stringify({ slug: a.slug, text: text.value.trim(), lang: LANG }) }); } catch { /* offline */ }
        if (r?.ok) { box.replaceChildren(el("p", { role: "status" }, t(`已发给${a.via ? " IT" : a.owner}，回复会寄到你的邮箱。`, `Sent to ${a.via ? "IT" : a.owner}. The answer will come to your email.`))); return; }
        send.disabled = false; msg.textContent = r?.status === 429 ? t("一小时内最多发 5 条，请稍后再发，或直接写信给 it@hq.awdpi.org。", "You can send 5 an hour. Try again later, or write to it@hq.awdpi.org.") : t("没有发出去，内容还在。请再试一次，或写信给 it@hq.awdpi.org。", "It was not sent; your text is still here. Try again, or write to it@hq.awdpi.org.");
      } }, t("发送", "Send"));
      box.replaceChildren(el("label", { for: "unclearText" }, t("哪一步没看懂，或者和你看到的页面不一样？", "Which step is unclear, or differs from what you see?")), text,
        el("p", { class: "after" }, t(`会连同你的名字和邮箱发给${a.via ? ` IT，由 IT 转给${a.owner}` : a.owner}。不要写密码，也不要写求助者的资料。`, `This goes to ${a.via ? `IT, who pass it on to ${a.owner},` : a.owner} with your name and email address. Do not write passwords or anything about people seeking help.`)), el("div", { class: "acts" }, send, el("button", { class: "plain", type: "button", onclick: start }, t("取消", "Cancel"))), msg);
    };
    start(); return box;
  }
  function pageArticle(slug) {
    const a = DATA.articles.find((x) => x.slug === slug);
    if (!a) {
      drawBar(false);
      show(FULL ? t("没有这篇文章", "There is no such article") : t("登录后查看", "Sign in to read this"), el("div", { class: "wide" }, el("h1", null, FULL ? t("没有这篇文章", "There is no such article") : t("登录后查看", "Sign in to read this")), noteLine(), el("p", null, FULL ? t("地址可能写错了，或者文章已经改名。", "The address may be wrong, or the article has a new name.") : t("这篇文章只给 AWDPI 成员看。", "This article is for AWDPI members only.")),
        FULL ? el("a", { class: "btn", href: "#/" }, t("回到首页", "Back to the start")) : signInBtn(t("用 AWDPI 账号登录", "Sign in with your AWDPI account")), FULL ? null : el("p", { class: "after" }, t("登不进去？看 ", "Cannot sign in? See "), el("a", { href: "#/cannot-sign-in" }, t("忘记密码、登不进去", "Forgotten password, cannot sign in")), t("。", "."))), foot());
      return;
    }
    drawBar(false); findBox.value = "";
    const group = DATA.groups.find(([g]) => g === a.group)[1]; const same = DATA.articles.filter((x) => x.group === a.group);
    const body = el("div", { class: "text" }); body.innerHTML = a.html; // our own articles, built by render.mjs
    if (a.zhOnly) body.prepend(el("p", { class: "note" }, "This article is in Chinese only for now."));
    pictures(body);
    const jump = (i) => (e) => { e.preventDefault(); const h = body.querySelector(`#s${i + 1}`); h.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" }); h.setAttribute("tabindex", "-1"); h.focus({ preventScroll: true }); };
    show(a.title, el("div", { class: "art" },
      el("nav", { class: "left", "aria-label": group }, el("p", null, group), same.map((x) => el("a", { href: `#/${x.slug}`, "aria-current": x === a ? "page" : null }, x.title))),
      el("article", { class: "body" }, el("p", { class: "crumb" }, el("a", { href: "#/" }, t("支持中心", "Support Centre")), " / ", group), el("h1", null, a.title), el("p", { class: "lead" }, a.lead),
        a.go ? el("a", { class: "btn", href: a.go[1], ...(a.go[1].startsWith("https://awdpi.org") ? {} : { target: "_blank", rel: "noopener" }) }, a.go[0]) : null, body,
        el("p", { class: "meta" }, t(`内容由${a.owner}负责，${a.checked} 核对`, `${a.owner} answers for this article. Checked on ${a.checked}.`)), unclear(a)),
      a.toc.length > 1 ? el("nav", { class: "toc", "aria-label": t("本页内容", "On this page") }, el("p", null, t("本页内容", "On this page")), a.toc.map((t, i) => el("a", { href: `#/${a.slug}`, onclick: jump(i) }, t))) : null), foot());
  }

  function route() {
    const h = decodeURIComponent(location.hash.replace(/^#\/?/, ""));
    if (!h) pageHome(); else if (h.startsWith("search/")) pageSearch(h.slice(7)); else pageArticle(h);
    scrollTo(0, 0);
  }
  find.addEventListener("submit", (e) => { e.preventDefault(); const q = findBox.value.trim(); if (q) location.hash = `#/search/${encodeURIComponent(q)}`; });
  if (EN) { document.title = "Support Centre | AWDPI"; document.querySelector(".skip").textContent = "Skip to content"; document.querySelector(".brand b").textContent = "Support Centre"; findBox.placeholder = "Search"; findBox.setAttribute("aria-label", "Search"); main.querySelector(".wait")?.replaceChildren("Opening…"); }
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
    if (!FULL && pub) DATA = local(pub);
    route();
  })();
})();
