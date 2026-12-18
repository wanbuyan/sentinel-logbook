// 共享查询、日志检索与证据展示
let snapshot,
  records = [],
  ips = [],
  end = 0,
  start = 0,
  logsA = [],
  logsB = [],
  busy = false;
const wall = !!document.getElementById("wall");
const pad = (n) => String(n).padStart(2, "0"),
  num = (n) => n.toLocaleString("en-US");
const time = (t) => new Date(t * 1000).toTimeString().slice(0, 8);
function stamp(t) {
  let d = new Date(t * 1000);
  return pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + " " + time(t);
}
const total = (a) => a.reduce((s, n) => s + n, 0);
function esc(x) {
  return String(x)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}
async function api(url, body) {
  const res = await fetch(
    "/api/" + url,
    body
      ? {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Sentinel": "1" },
          body: JSON.stringify(body),
        }
      : { cache: "no-store" },
  );
  const obj = await res.json();
  if (!res.ok) throw Error(obj.error || "请求失败");
  return obj;
}
async function refresh(force = false) {
  if (!force && (busy || (wall && historyOpen))) return;
  busy = true;
  try {
    const loaded = await api("summary");
    if (wall && historyOpen && !force) return;
    const changedMode = snapshot?.windows !== loaded.windows;
    snapshot = loaded;
    if (!wall && changedMode && !loaded.windows) nav();
    end = snapshot.now;
    start = end - 86400;
    const cut = wall ? -49 : -97;
    logsA = snapshot.logs[0].slice(cut);
    logsB = snapshot.logs[1].slice(cut);
    const ruleNames = new Map(snapshot.rules.map((r) => [r.id, r.name]));
    records = snapshot.alerts
      .filter((x) => ruleNames.has(x.kind) && (!wall || x.ts > start))
      .map((x) => ({
        ...x,
        t: groupFor(x.kind),
        when: x.ts,
        name: ruleNames.get(x.kind),
        src: [0, 3].includes(x.kind) ? 1 : 0,
      }));
    ips = [...new Set(records.map((x) => x.ip))];
    prepareSources();
    if (refreshLog && $("rows")) refreshLog();
    if (wall) {
      $("begin").textContent = stamp(start).slice(0, -3);
      lastBin = -1;
      drawn = -1;
      seek(elapsed);
    } else {
      document.querySelector(".asof").textContent = "更新于 " + time(end);
      render();
    }
    const search = $("search");
    if (search?.refreshAlerts) search.refreshAlerts();
    if ($("loginRecent")) updateLoginRecent();
  } catch (e) {
    $("modeName").textContent = "更新失败";
    console.error(e);
  } finally {
    busy = false;
  }
}
function source(j = -1) {
  let rows = snapshot.sources
    .map((s, i) =>
      j === -1 || j === i
        ? "<h3>" +
          sources[i] +
          "</h3>" +
          lineItem("来源状态", esc(s.state)) +
          lineItem("最近一条", s.last ? stamp(s.last) : "暂无记录") +
          lineItem("本次启动解析失败", s.errors + " 条") +
          lineItem("区间采集量", num(wall ? counts[i] : total(snapshot.logs[i].slice(-hours * 2))) + " 条")
        : "",
    )
    .join("");
  panel(
    "日志来源",
    channelInfo() +
      rows +
      '<br><button class="smalllink" onclick="sourceList(' +
      j +
      ')">查看关联告警</button>',
  );
}
function evidence(x) {
  return (
    '<div class="snippet" style="margin-top:9px;text-align:left">' +
    esc(
      "#" +
        x.id +
        "  " +
        (channelNames[x.channel] || sources[x.src]) +
        "  " +
        stamp(x.ts) +
        "  " +
        x.ip +
        "\n" +
        x.raw,
    ) +
    "</div>"
  );
}
function renderPayloads(target, rows) {
  const section = document.createElement("section");
  section.className = "response";
  function add(parent, tag, text, css = "") {
    const node = document.createElement(tag);
    node.className = css;
    node.textContent = text;
    parent.append(node);
    return node;
  }
  add(section, "h3", "攻击载荷");
  const hits = rows.filter((r) => r.feature);
  if (!hits.length) add(section, "small", "这条告警未保存输入内容，无法回看原文。");
  for (const row of hits) {
    const item = add(section, "div", "", "entry");
    add(item, "b", row.field_name + " · " + row.feature);
    add(item, "small", "日志 #" + row.id + " · " + stamp(row.ts) + " · 已拦截（HTTP 403）");
    if (row.preview === null) {
      add(item, "small", "该字段或内容可能包含敏感信息，未保存原文。");
    } else {
      add(item, "small", row.truncated ? "原始输入（仅显示前 512 个字符）" : "原始输入");
      const preview = add(item, "pre", row.preview, "snippet");
      preview.dir = "ltr";
      preview.style.maxHeight = "12em";
      preview.style.overflow = "auto";
    }
  }
  target.replaceChildren(section);
}
async function detail(i) {
  let x = records.find((r) => r.id === i);
  if (!x) return;
  panel(
    "告警详情",
    '<div class="row"><div class="flex">' +
      flag(x) +
      "<h2>" +
      esc(x.name) +
      "</h2></div>" +
      statusTag(x) +
      "</div>" +
      lineItem("告警编号", "#" + x.id) +
      lineItem("发生时间", stamp(x.when)) +
      lineItem("事件来源", esc(x.ip)) +
      lineItem("日志来源", x.kind >= 4 ? "课程资料站 · 网站请求" : sources[x.src]) +
      introduction(x.t, x) +
      lineItem("统计区间", time(x.when - x.seconds) + " – " + time(x.when)) +
      '<div id="payloads"></div><div id="response" class="response"></div><button class="smalllink" onclick="byIP(' +
      ips.indexOf(x.ip) +
      ')">查看同一来源</button><h3 id="proofTitle">关联日志</h3><div id="proof"></div><div class="response" id="audit"></div>',
  );
  responsePanel(x);
  const proof = $("proof");
  try {
    const rows = await api("events?alert=" + x.id);
    if (!proof.isConnected) return;
    if (x.kind === 4 || x.kind === 5) renderPayloads($("payloads"), rows);
    $("proofTitle").textContent = "关联日志（" + rows.length + " 条）";
    proof.innerHTML = rows.map(evidence).join("");
  } catch (e) {
    if (proof.isConnected) proof.textContent = "关联证据加载失败，请重新打开告警详情。";
  }
}
async function updateAlertView(action) {
  const clear = action === "clear",
    lastAlert = snapshot.lastAlert;
  if (
    clear &&
    !confirm(
      "清理全部来源的告警并重新计数？\\n控制台和大屏将隐藏所有已有告警，包括当前筛选范围外的记录。原始日志、证据、处置记录和封禁保持不变。",
    )
  )
    return;
  const tools = $("alertTools");
  tools.querySelectorAll("button").forEach((b) => (b.disabled = true));
  try {
    await api("alerts/view", { action, lastAlert });
    await refresh(true);
    if (tools.isConnected) {
      $("search").value = "";
      $("search").refreshAlerts();
      $("alertResult").textContent = clear
        ? "已清理，规则从新日志开始计数。"
        : "已恢复当前统计时段内的历史告警。";
    }
  } catch (e) {
    if (tools.isConnected) $("alertResult").textContent = e.message;
  } finally {
    tools.querySelectorAll("button").forEach((b) => (b.disabled = false));
  }
}
function list(title, fn = () => true, intro = "") {
  if (title === "告警中心" && !(wall && historyOpen)) {
    intro +=
      '<div id="alertTools" class="response"><div class="tools"><button class="act" id="clearAlerts">清理告警</button><button class="act" id="restoreAlerts" hidden>恢复历史告警</button></div><small role="status" id="alertResult"></small></div>';
  }
  panel(
    esc(title),
    intro +
      '<input class="search" aria-label="搜索告警" id="search" placeholder="搜索 IP、告警名称或日志源"><small class="count" id="count"></small><div id="matches"></div>',
  );
  if ($("alertTools")) {
    $("clearAlerts").onclick = () => updateAlertView("clear");
    $("restoreAlerts").onclick = () => updateAlertView("restore");
  }
  let previous = null;
  function match() {
    if ($("restoreAlerts")) $("restoreAlerts").hidden = !snapshot.hiddenThrough;
    const kw = $("search").value.trim().toLowerCase(),
      a = data
        .filter(fn)
        .filter((x) => (x.ip + x.name + names[x.t] + sources[x.src]).toLowerCase().includes(kw));
    const key = kw + "|" + a.map((x) => x.id + "-" + x.status).join(",");
    if (key === previous) return;
    previous = key;
    $("count").textContent = a.length + " 条告警";
    $("matches").innerHTML =
      a
        .map(
          (x) =>
            '<button class="record" onclick="detail(' +
            x.id +
            ')"><span class="row"><span class="flex">' +
            flag(x) +
            esc(x.name) +
            "</span><small>" +
            stamp(x.when) +
            '</small></span><span class="row"><small>' +
            esc(x.ip) +
            "</small>" +
            statusTag(x) +
            "</span></button>",
        )
        .join("") || (intro && !kw ? "<p>所选时段内没有这类告警。</p>" : "<p>未找到记录</p>");
  }
  $("search").refreshAlerts = match;
  $("search").oninput = match;
  match();
}
function displayGroups() {
  const rows = colors.map((color, i) => ({ color, i, n: data.filter((x) => x.t === i).length }));
  return rows.sort((a, b) => b.n - a.n || a.i - b.i);
}
// 规则编号固定，不能用列表位置代替。两种 Web 输入规则共用一个展示分类。
const windowsGroups = { 7: 0, 4: 1, 5: 1, 6: 2, 8: 3, 1: 4, 2: 5, 3: 6 };
function groupFor(id) {
  return snapshot.windows ? windowsGroups[id] : id;
}
const missingInfo = [
  "同一来源多次请求不存在的网页或文件，服务器返回 HTTP 404。",
  "失效书签、已下线的资料或输错网址都可能导致 404。反复打开同一个旧链接也会计数。",
];
const serverInfo = [
  "网站处理请求时连续出现 5xx 响应，说明服务器在处理这些请求时遇到了问题。",
  "应用异常、数据库连接失败或服务暂时不可用。可以对照同一时段的应用日志。",
];
const windowsInfo = [
  [
    "同一来源在短时间内访问了多个不同的缺失路径。重复访问同一路径只计一次。",
    "可能有人在查找可访问的资源，也可能是网页里有多条失效链接。可核对关联日志中的路径摘要。",
  ],
  [
    "资料站发现并拒绝了可疑输入。XSS 指可能被浏览器当作脚本的内容，SQL 注入指可能改变数据库查询含义的输入。",
    "搜索词或账号名中出现了可疑结构。课程代码片段也可能命中，请结合请求字段和前后操作判断。",
  ],
  [
    "有人登录课程资料站时多次输入了错误的账号或密码。仅统计资料站返回的认证失败记录。",
    "可能是忘记密码、浏览器自动填入旧密码，或多人共用一个 IP。仅凭失败次数无法确认有人在尝试破解密码。",
  ],
  [
    "同一来源在短时间内向课程资料站发送了大量业务请求，包括搜索、阅读和下载。",
    "连续刷新、集中下载或多人共用一个地址都可能使请求增多。仅凭数量无法确定发生了攻击。",
  ],
  missingInfo,
  serverInfo,
  [
    "Windows 系统日志或应用程序日志出现了错误或严重事件。按本机汇总，同一时间窗内合并提醒。",
    "程序崩溃、驱动故障或服务启动失败。可在关联日志中核对事件编号和提供程序。",
  ],
];
const fileInfo = [
  ["认证日志出现多次身份验证失败。", "密码输入错误或客户端保存的密码过期。请结合来源与时间核对。"],
  missingInfo,
  serverInfo,
  ["认证日志显示某项权限请求被拒绝。", "账号未获相应权限或操作超出授权范围。请确认请求是否符合预期。"],
];
function ruleCondition(r, id) {
  const duration = r.seconds % 60 === 0 ? r.seconds / 60 + " 分钟" : r.seconds + " 秒";
  const n = r.threshold;
  const ruleText = {
    0: "认证失败 " + n + " 次",
    1: "收到 " + n + " 次 404 响应",
    2: "收到 " + n + " 次 5xx 响应",
    3: snapshot.windows ? "出现 " + n + " 条错误或严重事件" : "权限请求被拒绝 " + n + " 次",
    4: "命中 XSS 特征 " + n + " 次",
    5: "命中 SQL 注入特征 " + n + " 次",
    6: "登录资料站失败 " + n + " 次",
    7: "有 " + n + " 个不同路径返回 404",
    8: "发出 " + n + " 次业务请求",
  };
  const source = id === 3 && snapshot.windows ? "本机" : snapshot.windows ? "同一来源 IP" : "同一来源";
  return (
    "<li>" +
    source +
    " 在 " +
    duration +
    "内" +
    ruleText[id] +
    "<span> · " +
    (r.enabled === 0 ? "已停用" : levels[r.level]) +
    "</span></li>"
  );
}
function introduction(i, event = null) {
  const [meaning, reason] = (snapshot.windows ? windowsInfo : fileInfo)[i];
  const rows = event
    ? ruleCondition(event, event.kind)
    : snapshot.rules
        .filter((r) => groupFor(r.id) === i)
        .map((r) => ruleCondition(r, r.id))
        .join("");
  const heading = event ? "触发时的规则 · 版本 " + event.version : "当前触发条件";
  const note =
    !event && snapshot.windows && [0, 1, 2, 3].includes(i) && !snapshot.channels?.http?.url
      ? "<p>当前未启用内置资料站，这类告警没有新的站点数据。</p>"
      : "";
  return (
    '<section class="alertIntro" aria-label="告警介绍"><p>' +
    meaning +
    "</p><h3>" +
    heading +
    "</h3><ul>" +
    rows +
    "</ul>" +
    note +
    "<h3>常见原因与核对方法</h3><p>" +
    reason +
    "</p></section>"
  );
}
async function updateLoginRecent() {
  const el = $("loginRecent");
  if (!el || el.dataset.loading) return;
  el.dataset.loading = "1";
  try {
    const rows = await api("events?channel=http&q=" + encodeURIComponent("POST /api/portal/login "));
    if (el !== $("loginRecent")) return;
    const recent = rows.filter((r) => r.kind === 6 || r.title.startsWith("429 ")).slice(0, 4);
    const table = recent
      .map(
        (r) =>
          "<p>" +
          stamp(r.ts) +
          "　" +
          esc(r.ip) +
          "　" +
          (r.kind === 6 ? "401 登录失败" : "429 请求受限") +
          "</p>",
      )
      .join("");
    el.innerHTML = table || "<p>最近 100 次登录请求中没有失败或受限记录。</p>";
  } catch {
    el.textContent = "读取失败，请到日志检索中查看网站请求。";
  } finally {
    delete el.dataset.loading;
  }
}
function byType(i) {
  const site = snapshot.channels?.http;
  const url = site?.local_url || site?.url;
  const live = snapshot.windows && i === 2 && url && !(wall && historyOpen);
  const info = live
    ? '<div class="alertIntro"><a class="smalllink" href="' +
      esc(url) +
      '" target="_blank" rel="noreferrer">打开本机资料站　' +
      esc(url) +
      "</a>" +
      '<h3>最近的登录异常</h3><div id="loginRecent"></div><p>仅 401 计入失败次数。达到阈值后暂停该 IP 登录 60 秒，期间返回 429。到期重新计数，同一规则窗口内只提醒一次。</p></div>'
    : "";
  list(names[i], (x) => x.t === i, introduction(i) + info);
  if (live) updateLoginRecent();
}
function byIP(i) {
  const ip = ips[i];
  list(ip, (x) => x.ip === ip);
}
let searchSeq = 0,
  refreshLog = null;
function logs() {
  panel(
    "日志检索",
    '<div class="flex"><input id="query" class="search" placeholder="搜索 IP 或日志原文"><select class="act" id="sourceFilter"><option value="-1">全部来源</option>' +
      (snapshot.windows
        ? Object.entries(channelNames)
            .filter(([k]) => k !== "auth")
            .map(([k, v]) => '<option value="' + k + '">' + v + "</option>")
            .join("")
        : '<option value="0">网站访问</option><option value="1">系统认证</option>') +
      '</select></div><div id="rows"></div><button class="act" id="more" style="margin-top:14px">加载更早记录</button>',
  );
  async function run(before = 2147483647) {
    let key = ++searchSeq;
    const rows = await api(
      "events?q=" +
        encodeURIComponent($("query").value) +
        (snapshot.windows && $("sourceFilter").value !== "-1" ? "&channel=" : "&src=") +
        $("sourceFilter").value +
        "&before=" +
        before,
    );
    if (!$("rows") || key !== searchSeq) return;
    if (before === 2147483647) $("rows").innerHTML = "";
    $("rows").insertAdjacentHTML("beforeend", rows.map(evidence).join("") || "<p>没有更多记录</p>");
    $("more").hidden = rows.length < 100;
    $("more").onclick = () => run(rows.at(-1).id);
  }
  const query = $("query");
  refreshLog = () => {
    if (
      $("query") === query &&
      $("rows").childElementCount < 100 &&
      $("rows").closest(".drawer").scrollTop < 4
    )
      run();
  };
  $("query").oninput = () => run();
  $("sourceFilter").onchange = () => run();
  run();
}
function rules(note = "") {
  panel(
    "规则管理",
    "<p>保存后从下一条新日志重新计数。旧告警保留原有阈值和证据。</p>" +
      (snapshot.windows
        ? "<p>登录失败按下方时间窗和阈值统计，达到阈值后暂停该 IP 登录 60 秒。关闭提醒不影响登录限制和输入拦截。</p>"
        : "") +
      '<div id="msg" role="status" style="color:var(--mint);margin-top:8px">' +
      esc(note) +
      "</div>" +
      snapshot.rules
        .map(
          (r) =>
            '<form class="rule" onsubmit="saveRule(event,' +
            r.id +
            ')"><div class="row"><b>' +
            esc(r.name) +
            '</b><label><input type="checkbox" name="enabled" ' +
            (r.enabled ? "checked" : "") +
            '> 启用</label></div><div class="row" style="margin:12px 0"><label>时间窗（秒）<input type="number" name="seconds" required min="1" max="3600" value="' +
            r.seconds +
            '"></label><label>阈值（次）<input type="number" name="threshold" required min="1" max="100" value="' +
            r.threshold +
            '"></label><label>风险等级<select name="level">' +
            levels
              .map(
                (v, i) =>
                  '<option value="' + i + '" ' + (i === r.level ? "selected" : "") + ">" + v + "</option>",
              )
              .join("") +
            '</select></label></div><div class="row"><small>版本 ' +
            r.version +
            '</small><button type="submit" class="act">保存规则</button></div></form>',
        )
        .join(""),
  );
}
async function saveRule(ev, id) {
  ev.preventDefault();
  const f = ev.target.elements;
  try {
    await api("rules", {
      id,
      enabled: +f.enabled.checked,
      seconds: +f.seconds.value,
      threshold: +f.threshold.value,
      level: +f.level.value,
    });
    await refresh(true);
    rules("已保存，版本 " + snapshot.rules.find((r) => r.id === id).version);
  } catch (e) {
    $("msg").textContent = e.message;
  }
}
function openView(k) {
  if (k === "wall") {
    location.href = "/screen";
    return;
  }
  if (k === "profile")
    return panel(
      "管理员",
      lineItem("使用范围", "隔离实训环境") +
        lineItem(
          "数据模式",
          snapshot.mode === "preview" ? "合成示例" : snapshot.windows ? "Windows 实采" : "日志文件实采",
        ) +
        '<p>此角色可修改规则、查询日志并更新告警处理状态。</p><button class="act" onclick="openView(\'sources\')">查看日志来源</button>',
    );
  if (k === "home") return home();
  if (k === "logs") return logs();
  if (k === "alerts") return list("告警中心");
  if (k === "blocks") return manageBlocks();
  if (k === "rules") return rules();
  return source();
}

// 实时观测和告警分开。TCP 对端不用于推断访问方向。
let activity = null,
  fetchSeq = 0,
  feedMode = "observed",
  rankMode = "tcp",
  savedRank = "tcp";
const channelNames = {
  tcp: "TCP 连接",
  http: "网站请求",
  System: "系统日志",
  Application: "应用日志",
  Security: "Windows 登录成功记录",
  auth: "系统认证",
};
function prepareSources() {
  const windows = snapshot.windows;
  sources.splice(0, 2, ...(windows ? ["网络活动", "Windows 事件"] : ["Nginx 访问日志", "Linux 认证日志"]));
  if (windows) {
    names.splice(
      0,
      names.length,
      "疑似扫描",
      "Web 攻击迹象",
      "站点登录失败",
      "请求量异常",
      "重复 404",
      "服务端错误",
      "主机错误",
    );
    colors.splice(0, colors.length, red, gold, "#a3adff", mint, "#69cef6", "#c698fb", "#819cb9");
  }
  document.body.classList.toggle("portalRules", windows);
  $("modeName").textContent = windows ? "" : "日志文件实采";
  const channels = Object.values(snapshot.channels || {});
  const info = channels.length ? channels : snapshot.sources;
  const good = info.filter((x) => x.state === "可读取").length;
  $("srcState").textContent = good + " / " + info.length + " 个来源可读";
  $("srcState").style.color = good === info.length ? "" : "#efbd62";
  $("modeName").title = info
    .filter((x) => x.state !== "可读取")
    .map((x) => (x.label || "来源") + " " + x.state)
    .join(" · ");
  if (!wall && snapshot.windows)
    $("modeName").textContent = "Windows 实采 · " + good + "/" + info.length + " 个来源可读";
  if (snapshot.mode === "preview") {
    $("modeName").textContent = "预览 · 合成数据";
    $("srcState").textContent = "仅示例记录";
    $("srcState").style.color = "";
    document.title = "哨兵 · 示例预览";
  }
  const site = snapshot.channels?.http;
  const target = site?.local_url || site?.url;
  if (!wall && $("siteLink") && $("siteLink").href !== target) $("siteLink").remove();
  if (!wall && snapshot.windows && target && !$("siteLink")) {
    const link = document.createElement("a");
    link.id = "siteLink";
    link.className = "nav";
    link.textContent = "打开被监测站点";
    link.href = target;
    link.title = target;
    link.style.cssText = "flex-direction:column;align-items:flex-start;justify-content:center;gap:1px";
    const subtitle = document.createElement("small");
    subtitle.textContent = "端口 " + new URL(target).port;
    link.appendChild(subtitle);
    link.target = "_blank";
    link.rel = "noreferrer";
    $("nav").appendChild(link);
  }
  if (wall) {
    document
      .querySelectorAll("[data-source]")
      .forEach((el) => (el.textContent = sources[+el.dataset.source]));
  }
  if (!windows && rankMode === "tcp") rankMode = "clients";
  $("rankMode").querySelector("[value=tcp]").hidden = !windows;
  $("rankMode").value = rankMode;
}
function channelInfo() {
  if (!snapshot.windows) return "<p>从配置的访问和认证日志文件读取。</p>";
  const ch = snapshot.channels;
  const site = ch.http;
  const local = site?.local_url || site?.url;
  const addressLine = (label, url) =>
    "<p>" + label + '<br><b style="user-select:all">' + esc(url) + "</b></p>";
  const link = local
    ? '<p><a class="act" href="' +
      esc(local) +
      '" target="_blank" rel="noreferrer">打开被监测站点</a></p>' +
      addressLine(site.local_url ? "Windows 本机地址" : "站点地址", local) +
      (site.nat_url
        ? addressLine("Kali 访问地址（VMware NAT）", site.nat_url)
        : site.url !== local
          ? addressLine("指定网卡地址", site.url)
          : "") +
      "<p>只记录实际网站操作。控制台轮询、样式和脚本加载不计入。</p>"
    : "";
  return (
    link +
    Object.entries(ch)
      .map(([k, v]) => lineItem(esc(v.label), esc(v.state) + (v.checked ? " · " + time(v.checked) : "")))
      .join("") +
    "<p>当前已建立的非回环 TCP 连接 " +
    (ch.tcp.active ?? "—") +
    " 条。首次观测和新出现的连接计入日志。对端地址不能说明由哪一方发起连接。</p>" +
    "<p>系统和应用日志只保存事件编号、级别、时间与提供程序。Windows 登录审核仅读取成功记录。</p>"
  );
}
function syncActivity() {
  if (!snapshot) return;
  const replay = wall && historyOpen;
  $("feedMode").hidden = replay;
  $("rankMode").hidden = replay;
  $("feedLabel").hidden = !replay;
  $("rankLabel").hidden = !replay;
  $("showAll").onclick = () => (replay || feedMode === "alerts" ? list("告警中心") : logs());
  if (replay) {
    $("rankUnit").textContent = "告警数";
    return;
  }
  const seq = ++fetchSeq;
  api("activity?hours=" + (wall ? 24 : hours) + "&until=" + end)
    .then((v) => {
      if (seq !== fetchSeq || (wall && historyOpen)) return;
      activity = v;
      if (feedMode === "observed") drawActivity();
      if (rankMode !== "alerts") drawTop();
      else $("rankUnit").textContent = "告警数";
    })
    .catch(() => {
      $("modeName").textContent = "活动更新失败";
    });
}
function drawActivity() {
  const tbody = $(wall ? "events" : "recent");
  const columns = ["记录时间", "日志源", "活动摘要", "地址", "地址类型", "记录号", ""];
  tbody
    .closest("table")
    .querySelectorAll("thead th")
    .forEach((el, i) => (el.textContent = columns[i]));
  tbody.innerHTML =
    activity.latest
      .slice(0, wall ? 6 : 5)
      .map((x) => {
        const label = x.channel === "tcp" ? "对端" : x.ip === "本机" ? "无远端 IP" : "来源";
        return (
          '<tr tabindex="0" onclick="eventInfo(' +
          x.id +
          ")\" onkeydown=\"if(event.key==='Enter')eventInfo(" +
          x.id +
          ')"><td>' +
          (wall ? stamp(x.ts) : time(x.ts)) +
          "</td><td>" +
          esc(channelNames[x.channel] || sources[x.src]) +
          '</td><td><span class="obsText" title="' +
          esc(x.title) +
          '">' +
          esc(x.title) +
          '</span></td><td class="mono"><span class="obsIP" title="' +
          esc(x.ip) +
          '">' +
          esc(x.ip) +
          "</span></td><td>" +
          label +
          "</td><td>#" +
          x.id +
          '</td><td class="last">' +
          ic("right", 15) +
          "</td></tr>"
        );
      })
      .join("") || '<tr><td colspan="7">该时段暂无采集记录，请检查数据源管理</td></tr>';
}
function drawTop() {
  const rows = activity.top[rankMode];
  $("rankUnit").textContent = rankMode === "tcp" ? "观测次数" : "记录数";
  $(wall ? "ranksw" : "ranking").innerHTML =
    rows
      .map((r, i) => {
        let val = '<span class="mono obsIP" title="' + esc(r.ip) + '">' + esc(r.ip) + "</span>",
          pct = (r.n * 100) / rows[0].n;
        return (
          '<button class="rank" onclick="peerLogs(' +
          i +
          ')">' +
          (wall
            ? '<span class="pos">' +
              pad(i + 1) +
              "</span>" +
              val +
              '<span class="meter"><i style="width:' +
              pct +
              '%"></i></span><b>' +
              r.n +
              "</b>"
            : '<span class="row"><span class="flex"><i>' +
              pad(i + 1) +
              "</i>" +
              val +
              "</span><b>" +
              r.n +
              '</b></span><div class="track"><div style="width:' +
              pct +
              '%"></div></div>') +
          "</button>"
        );
      })
      .join("") ||
    '<p class="emptyObs">' +
      (rankMode === "tcp" ? "尚未观测到非回环 TCP 连接" : "暂无带地址的网站访问或认证记录") +
      "</p>";
}
async function eventInfo(id) {
  const [x] = await api("events?id=" + id);
  if (!x) return;
  panel(
    "采集记录 #" + id,
    lineItem("日志源", esc(channelNames[x.channel] || sources[x.src])) +
      lineItem("记录时间", stamp(x.ts)) +
      lineItem(x.channel === "tcp" ? "TCP 对端" : "事件来源", esc(x.ip)) +
      evidence(x) +
      (x.channel === "tcp" ? "<p>连接表只表示双方已建立连接，不代表对端主动访问本机。</p>" : ""),
  );
}
async function peerLogs(i) {
  const ip = activity.top[rankMode][i].ip;
  const tag = rankMode === "tcp" ? "tcp" : "clients";
  const rows = await api(
    "events?ip=" +
      encodeURIComponent(ip) +
      "&channel=" +
      tag +
      "&from=" +
      activity.fromTime +
      "&until=" +
      activity.until,
  );
  panel(
    esc(ip),
    "<p>" +
      (tag === "tcp" ? "TCP 对端 · 首次观测和新增连接" : "实际访问或登录审核来源") +
      " · 最多显示最近 100 条</p>" +
      rows.map(evidence).join(""),
  );
}
function switchObs() {
  if ($("rankMode").value !== rankMode) $(wall ? "ranksw" : "ranking").innerHTML = "";
  if ($("feedMode").value !== feedMode) $(wall ? "events" : "recent").innerHTML = "";
  feedMode = $("feedMode").value;
  rankMode = $("rankMode").value;
  if (wall) updateRecordViews();
  else render();
}
function alertHead() {
  const head = $(wall ? "events" : "recent")
    .closest("table")
    .querySelectorAll("thead th");
  head.forEach(
    (t, i) => (t.textContent = ["告警时间", "风险等级", "告警名称", "事件来源", "日志源", "处理状态", ""][i]),
  );
}

// 资料站处置和告警状态独立，均写入操作记录。
function manageBlocks() {
  panel("IP 黑名单", '<div id="response" class="response"></div><div class="response" id="audit"></div>');
  responsePanel(null);
}
const actionTime = (t) => new Date(t * 1000).getFullYear() + "-" + stamp(t);
function historyRows(rows) {
  return rows
    .map(
      (r) =>
        '<div class="entry"><b>' +
        esc(r.action) +
        "</b>　" +
        esc(r.ip) +
        "<small>" +
        actionTime(r.ts) +
        (r.alert_id ? " · 告警 #" + r.alert_id : "") +
        (r.until_ts ? " · 截止 " + actionTime(r.until_ts) : "") +
        '</small><div class="note">' +
        esc(r.note) +
        "</div></div>",
    )
    .join("");
}
async function responsePanel(x) {
  const root = $("response"),
    audit = $("audit"),
    id = x?.id,
    query = "response?alert=" + (id || 0);
  root.textContent = "正在读取处置记录…";
  try {
    const model = await api(query);
    if (!root.isConnected) return;
    const canBlock = snapshot.windows && (!x || (![0, 3].includes(x.kind) && /^\d+(\.\d+){3}$/.test(x.ip)));
    const blocks = model.blocks;
    const add = canBlock && (!x || !blocks.length);
    root.innerHTML =
      (x
        ? "<h3>告警处置</h3>"
        : "<small>仅限制课程资料站访问。共 " + blocks.length + " 个 IP 受限。</small>") +
      '<label>处理备注<textarea id="actionNote" rows="2" maxlength="400" placeholder="填写判断依据或处理原因（选填）"></textarea></label>' +
      (x
        ? '<div class="tools">' +
          st
            .map(
              (s, k) =>
                '<button class="act" data-state="' +
                k +
                '" ' +
                (x.status === k ? "disabled" : "") +
                ">" +
                (k === 3 ? "标记误报" : s) +
                "</button>",
            )
            .join("") +
          '<button class="act" id="addNote">保存备注</button></div>'
        : "") +
      (canBlock
        ? (x ? "<h3>资料站访问限制</h3><small>修改告警状态不会解除 IP 限制。</small>" : "") +
          (add
            ? '<form id="addBlock" class="tools">' +
              (x
                ? "<b>" + esc(x.ip) + "</b>"
                : '<input aria-label="来源 IPv4 地址" name="ip" placeholder="来源 IPv4 地址" size="16" required maxlength="15">') +
              '<select aria-label="封禁时长" name="minutes"><option value="1">1 分钟</option><option value="5">5 分钟</option><option value="15">15 分钟</option><option value="60">1 小时</option><option value="1440">24 小时</option><option value="0">长期，手动解除</option></select><button class="act primary">封禁 IP</button></form>'
            : "") +
          (x ? '<button class="smalllink" id="allBlocks">管理 IP 黑名单</button>' : "<h3>当前封禁</h3>") +
          '<div id="activeBlocks"></div>'
        : "") +
      '<div role="alert" id="actionError"></div>';
    const error = $("actionError"),
      note = $("actionNote");
    let saving = false;
    async function submit(payload) {
      if (saving) return;
      saving = true;
      try {
        await api("response", { id, ...payload, note: note.value });
        await refresh(true);
        if (root.isConnected) x ? detail(id) : manageBlocks();
      } catch (e) {
        error.textContent = e.message;
        saving = false;
      }
    }
    root
      .querySelectorAll("[data-state]")
      .forEach((b) => (b.onclick = () => submit({ action: "status", status: Number(b.dataset.state) })));
    if (x) $("addNote").onclick = () => (note.value.trim() ? submit({ action: "note" }) : note.focus());
    if (canBlock) {
      if (x) $("allBlocks").onclick = manageBlocks;
      if (add)
        $("addBlock").onsubmit = (e) => {
          e.preventDefault();
          const f = e.target.elements,
            ip = x ? x.ip : f.ip.value.trim(),
            minutes = Number(f.minutes.value);
          const msg =
            "确认" +
            (minutes ? "封禁 " + minutes + " 分钟" : "长期封禁") +
            "？\n" +
            ip +
            " 将无法访问课程资料站。管理控制台仍可访问。";
          if (confirm(msg)) submit({ action: "block", ip, minutes });
        };
      const active = $("activeBlocks");
      active.innerHTML =
        blocks
          .map(
            (b) =>
              '<div class="entry"><div class="row"><b>' +
              esc(b.ip) +
              '</b><button class="act" data-release="' +
              b.id +
              '">解除封禁</button></div><small>' +
              (b.until_ts ? "自动解除于 " + actionTime(b.until_ts) : "长期封禁") +
              (b.alert_id ? " · 告警 #" + b.alert_id : "") +
              '</small><div class="note">' +
              esc(b.note) +
              "</div></div>",
          )
          .join("") || (!x ? "<small>暂无受限 IP</small>" : "");
      active.querySelectorAll("[data-release]").forEach(
        (btn) =>
          (btn.onclick = () => {
            const b = blocks.find((r) => r.id === Number(btn.dataset.release));
            if (confirm("恢复 " + b.ip + " 对课程资料站的访问？"))
              submit({ action: "release", ip: b.ip, blockId: b.id });
          }),
      );
    }
    audit.innerHTML =
      '<h3>处置记录</h3><div id="actionList"></div><button class="smalllink" id="moreActions">加载更早记录</button>';
    const items = $("actionList"),
      more = $("moreActions");
    function append(page) {
      items.insertAdjacentHTML("beforeend", historyRows(page.history) || "<small>暂无处置记录</small>");
      more.hidden = !page.more;
      more.style.display = page.more ? "flex" : "none";
      more.onclick = async () => {
        more.disabled = true;
        try {
          append(await api(query + "&before=" + page.history.at(-1).id));
        } catch (e) {
          error.textContent = e.message;
        } finally {
          more.disabled = false;
        }
      };
    }
    append(model);
    if (canBlock) {
      const timer = setInterval(async () => {
        if (!root.isConnected || !audit.contains(items)) return clearInterval(timer);
        if (saving) return;
        try {
          const next = await api(query);
          if (
            root.isConnected &&
            audit.contains(items) &&
            !saving &&
            next.blocks.map((b) => b.id).join() !== blocks.map((b) => b.id).join()
          ) {
            clearInterval(timer);
            const ip = $("addBlock")?.elements.ip?.value,
              minutes = $("addBlock")?.elements.minutes.value;
            await responsePanel(x);
            if (root.isConnected) {
              $("actionNote").value = note.value;
              if (ip && $("addBlock")) $("addBlock").elements.ip.value = ip;
              if (minutes && $("addBlock")) $("addBlock").elements.minutes.value = minutes;
            }
          }
        } catch (e) {
          error.textContent = e.message;
        }
      }, 3000);
    }
  } catch (e) {
    root.textContent = e.message;
  }
}
