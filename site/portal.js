"use strict";
const $ = (id) => document.getElementById(id);
const paths = {
  library:
    "M3 4c4-1 6 0 9 2 3-2 5-3 9-2v14c-4-1-6 0-9 2-3-2-5-3-9-2z M12 6v14 M6 8l3 1 M6 12l3 1 M15 9l3-1 M15 13l3-1",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0z M15 15l6 6",
  grid: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  network: "M9 3h6v5H9z M3 16h6v5H3z M15 16h6v5h-6z M12 8v4 M6 16v-4h12v4",
  log: "M4 3h16v18H4z M8 16v-3 M12 16V7 M16 16v-6",
  shield: "M12 2L4 5v6c0 5 4 9 8 11 4-2 8-6 8-11V5z M9 11l2 2 4-4",
  screen: "M3 4h18v13H3z M12 17v3 M8 20h8 M7 8l2 2-2 2 M12 12h4",
  sort: "M4 5h16 M4 11h12 M4 17h7",
  close: "M5 5l14 14M19 5L5 19",
  save: "M6 3h12v18l-6-4-6 4z",
  download: "M12 3v12 M7 10l5 5 5-5 M4 15v5h16v-5",
  doc: "M5 2h9l5 5v15H5z M14 2v6h5 M9 12h6 M9 16h5",
  lab: "M5 2h9l5 5v15H5z M14 2v6h5 M8 12l3 3-3 3 M13 18h3",
  notes: "M5 2h9l5 5v15H5z M14 2v6h5 M8 12l1 1 2-2 M13 12h3 M8 17l1 1 2-2 M13 17h3",
};
function icon(key) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const path = document.createElementNS(svg.namespaceURI, "path");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  path.setAttribute("d", paths[key]);
  svg.append(path);
  return svg;
}
document.querySelectorAll("[data-icon]").forEach((el) => el.append(icon(el.dataset.icon)));
document.querySelectorAll(".close").forEach((el) => (el.onclick = () => el.closest("dialog").close()));
function node(tag, text = "", cls = "") {
  const el = document.createElement(tag);
  el.className = cls;
  el.textContent = text;
  return el;
}
function button(text, handler, cls = "") {
  const el = node("button", text, cls);
  el.onclick = handler;
  return el;
}
const pressed = (el, state) => el.setAttribute("aria-pressed", String(state));
const topics = {
  全部分类: "grid",
  网络基础: "network",
  "Web 安全": "shield",
  系统运维: "screen",
  日志分析: "log",
};
const formats = { 全部类型: "", 课程讲义: "doc", 实验手册: "lab", 复习提纲: "notes" };
let books = [],
  saved = [],
  user = null,
  mine = false,
  topic = "全部分类",
  format = "全部类型",
  word = "";
let signup = false,
  request = 0,
  notifier,
  pending = null;
function notice(message) {
  clearTimeout(notifier);
  $("notice").textContent = message;
  $("notice").hidden = false;
  notifier = setTimeout(() => ($("notice").hidden = true), 3200);
}
async function api(path, data) {
  const res = await fetch(
    "/api/portal/" + path,
    data
      ? {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Course": "1" },
          body: JSON.stringify(data),
        }
      : { cache: "no-store" },
  );
  const result = await res.json();
  if (!res.ok)
    throw Object.assign(new Error(result.error || "请求失败，请刷新后重试。"), {
      status: res.status,
      retryAfter: result.retryAfter,
    });
  return result;
}
let loginUntil = 0,
  loginTimer,
  submitting = false;
function renderLoginWait() {
  clearTimeout(loginTimer);
  const wait = signup ? 0 : Math.max(0, Math.ceil((loginUntil - Date.now()) / 1000));
  $("submit").disabled = submitting || wait > 0;
  $("switchType").disabled = submitting;
  $("submit").textContent = signup ? "注册并登录" : wait ? wait + " 秒后重试" : "登录";
  if (wait) {
    $("error").textContent = "登录失败次数过多，已暂停登录。";
    $("error").dataset.paused = "1";
    loginTimer = setTimeout(renderLoginWait, 1000);
  } else if ($("error").dataset.paused) {
    delete $("error").dataset.paused;
    $("error").textContent = "";
  }
}
function showAuth(create, after = null) {
  pending = after;
  signup = create;
  $("signin").reset();
  $("repeat").hidden = !create;
  $("signin").elements.confirm.required = create;
  $("signin").elements.password.minLength = create ? 10 : 1;
  $("signin").elements.password.placeholder = create ? "至少 10 个字符" : "请输入密码";
  $("signin").elements.password.autocomplete = create ? "new-password" : "current-password";
  $("error").textContent = "";
  $("authTitle").textContent = create ? "注册资料站账号" : "登录课程资料站";
  renderLoginWait();
  $("hint").hidden = !create;
  $("switchType").textContent = create ? "已有账号，去登录" : "还没有账号？注册";
  if (!$("auth").open) $("auth").showModal();
  $("signin").elements.name.focus();
}
$("auth").onclose = () => $("signin").reset();
$("switchType").onclick = () => showAuth(!signup, pending);
$("signin").onsubmit = async (event) => {
  event.preventDefault();
  if (submitting || (!signup && Date.now() < loginUntil)) return;
  const fields = event.target.elements;
  if (signup && fields.confirm.value !== fields.password.value) {
    $("error").textContent = "两次输入的密码不一致。";
    return;
  }
  submitting = true;
  renderLoginWait();
  try {
    await api(signup ? "register" : "login", { name: fields.name.value, password: fields.password.value });
    $("auth").close();
    const after = pending;
    pending = null;
    await load(word);
    if (after && user) after();
  } catch (e) {
    if (e.retryAfter) loginUntil = Date.now() + 1000 * e.retryAfter;
    $("error").textContent = e.message;
  } finally {
    submitting = false;
    renderLoginWait();
  }
};
async function logout() {
  clearTimeout(notifier);
  $("notice").hidden = true;
  try {
    await api("logout", {});
    user = null;
    saved = [];
    reset();
  } catch (e) {
    notice(e.message);
  }
}
function account() {
  if (user) {
    const logoutBtn = button("退出登录", logout);
    logoutBtn.id = "logout";
    $("account").replaceChildren(node("span", user), logoutBtn);
  } else {
    const login = button("登录", () => showAuth(false)),
      register = button("注册", () => showAuth(true), "primary");
    login.id = "login";
    register.id = "register";
    $("account").replaceChildren(login, register);
  }
}
async function save(id) {
  if (!user)
    return showAuth(false, () => {
      if (!saved.includes(id)) save(id);
    });
  const add = !saved.includes(id);
  try {
    await api("save", { id: String(id), saved: add ? "1" : "0" });
    saved = add ? [...new Set([...saved, id])] : saved.filter((x) => x !== id);
    render();
    if ($("reader").open) $("actions").replaceChildren(...actions(id, true));
    else notice(add ? "已加入我的收藏" : "已取消收藏");
  } catch (e) {
    if (e.status === 401) {
      user = null;
      saved = [];
      mine = false;
      render();
      showAuth(false);
    } else notice(e.message);
  }
}
function actions(id, full = false) {
  const marked = saved.includes(id),
    label = marked ? "取消收藏" : "收藏";
  const mark = button(full ? label : "", () => save(id), "tool bookmark");
  pressed(mark, marked);
  mark.prepend(icon("save"));
  mark.setAttribute("aria-label", label);
  mark.title = label;
  const link = node("a", full ? "下载文档" : "", full ? "primary" : "tool");
  link.href = "/download/" + id;
  link.title = "下载文档";
  link.setAttribute("aria-label", "下载文档");
  link.prepend(icon("download"));
  return full ? [link, mark] : [mark, link];
}
const metadata = (b) => b.category + "　·　" + b.format;
async function read(id) {
  try {
    const b = await api("read?id=" + id);
    $("meta").textContent = metadata(b);
    $("bookTitle").textContent = b.title;
    $("article").replaceChildren(...b.content.split("\n\n").map((t, i) => node(i % 2 ? "p" : "h3", t)));
    $("actions").replaceChildren(...actions(id, true));
    $("reader").showModal();
    $("reader").scrollTop = 0;
  } catch (e) {
    notice(e.message);
  }
}
function entry(b) {
  const el = node("div", "", "entry"),
    doc = node("div", "", "doc " + formats[b.format]);
  doc.append(icon(formats[b.format]));
  const copy = node("div", "", "copy");
  copy.append(
    node("div", metadata(b), "meta"),
    button(b.title, () => read(b.id), "title"),
    node("p", b.summary),
  );
  const controls = node("div", "", "controls");
  controls.append(...actions(b.id));
  el.append(doc, copy, controls);
  return el;
}
function filters(target, choices, key, list, selected, choose) {
  $(target).replaceChildren(
    ...Object.keys(choices).map((v, i) => {
      const el = button(v, () => {
        choose(v);
        render();
      });
      pressed(el, v === selected);
      if (target === "topics") el.prepend(icon(choices[v]));
      el.append(node("small", i ? list.filter((b) => b[key] === v).length : list.length));
      return el;
    }),
  );
}
function empty(msg) {
  const el = node("div", "", "empty");
  el.append(
    node("p", msg),
    button("查看全部资料", () => reset()),
  );
  $("list").replaceChildren(el);
}
function render() {
  account();
  pressed($("all"), !mine);
  pressed($("mine"), mine);
  $("heading").textContent = mine ? "我的收藏" : "网络安全课程资料";
  const items = books.filter((b) => !mine || saved.includes(b.id));
  const matchesTopic = (b) => topic === "全部分类" || topic === b.category;
  const matchesFormat = (b) => format === "全部类型" || format === b.format;
  filters("topics", topics, "category", items.filter(matchesFormat), topic, (v) => (topic = v));
  filters("formats", formats, "format", items.filter(matchesTopic), format, (v) => (format = v));
  const rows = items.filter(matchesTopic).filter(matchesFormat);
  if ($("sort").value === "title") rows.sort((a, b) => a.title.localeCompare(b.title, "zh-CN"));
  $("total").textContent = (word ? "搜索结果" : "资料列表") + " · " + rows.length + " 份";
  $("list").replaceChildren(...rows.map(entry));
  if (!rows.length)
    empty(
      mine && !saved.length
        ? "还没有收藏，点击资料旁的书签即可收藏。"
        : "没有匹配的资料，请更换关键词或筛选条件。",
    );
}
async function load(value, search = false) {
  const seq = ++request;
  try {
    const result = await api(search || value ? "search?q=" + encodeURIComponent(value) : "library");
    if (seq !== request) return;
    if (result.loginWait > 0) {
      loginUntil = Date.now() + 1000 * result.loginWait;
      renderLoginWait();
    }
    ({ books, saved, name: user } = result);
    if (!user) mine = false;
    word = value;
    render();
  } catch (e) {
    if (seq !== request) return;
    $("total").textContent = "请求未完成";
    empty(e.message);
  }
}
function reset(favorites = false) {
  mine = favorites;
  topic = "全部分类";
  format = "全部类型";
  $("word").value = "";
  load("");
}
$("search").onsubmit = (e) => {
  e.preventDefault();
  load($("word").value.trim(), true);
};
$("word").onsearch = () => {
  if (!$("word").value && word) load("");
};
$("sort").onchange = render;
$("all").onclick = () => reset();
$("mine").onclick = () => (user ? reset(true) : showAuth(false, () => reset(true)));
$("login").onclick = () => showAuth(false);
$("register").onclick = () => showAuth(true);
load("");
