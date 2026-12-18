"use strict";

const $ = id => document.getElementById(id);
const panel = $("panel");
let current = null;
let switching = false;
let firstInviteServer = "";
let inviteTimer;
const serverHint = $("join-hint").textContent;
let localNets = [];
let manualNets = [];
let selection = new Set();
let editing = false;
let pending = false;
let viewKey = "";
let timer;
let revision = 0;

async function request(path, method = "GET", body) {
  const response = await fetch("/api/" + path, {
    method,
    cache: "no-store",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  const data = await response.json();
  if (!response.ok) {
    const err = new Error(data.error || "请求失败，请重试。");
    err.detail = data.detail || "";
    if (response.status === 409 && /^[0-9a-f]{64}$/i.test(data.pin)) err.pin = data.pin;
    throw err;
  }
  return data;
}

// 同一条故障轮询刷新时，保留用户已展开的技术详情。
function feedback(id, text, error, detail = "") {
  const box = $(id + "-box");
  const summary = $(id);
  const details = $(id + "-details");
  const raw = $(id + "-detail");
  box.hidden = !text;
  box.classList.toggle("alert", error);
  if (summary.textContent === text && raw.textContent === detail) return;
  if (summary.textContent !== text || !detail) details.open = false;
  const [title, ...lines] = text.split("\n");
  summary.textContent = title;
  if (lines.length) {
    const advice = document.createElement("span");
    advice.className = "advice";
    advice.textContent = "\n" + lines.join("\n");
    summary.append(advice);
  }
  details.hidden = !detail;
  raw.textContent = detail;
}

function message(text, error = false, detail = "") {
  feedback("message", text, error, detail);
  if (error) $("message-box").closest("footer").scrollIntoView?.({ block: "nearest" });
}

for (const details of document.querySelectorAll(".feedback details")) {
  details.ontoggle = () => {
    if (details.open) (details.closest("footer") || details).scrollIntoView?.({ block: "nearest" });
  };
}

$("join-card").addEventListener("input", () => {
  if (!pending) message("");
}, true);

// 编辑器和实时状态分开更新，轮询不重置正在输入的表单。
function renderChoices() {
  const automatic = $("auto-share").checked;
  if (automatic) selection = new Set(localNets);

  const choices = $("choices");
  const available = new Set([...localNets, ...manualNets, ...selection]);
  const key = JSON.stringify([localNets, manualNets, [...available]]);
  if (key !== choices.dataset.key) {
    choices.dataset.key = key;
    choices.replaceChildren();
    for (const cidr of available) {
      const label = document.createElement("label");
      label.className = "check";
      const input = document.createElement("input");
      input.type = "checkbox";
      input.value = cidr;
      const suffix = localNets.includes(cidr) ? "" :
        manualNets.includes(cidr) ? "（虚拟交换机，仅手动共享）" : "（当前未检测到）";
      label.append(input, cidr + suffix);
      choices.append(label);
    }
  }
  for (const item of choices.querySelectorAll("input")) {
    item.checked = selection.has(item.value);
  }
  $("selection-hint").textContent = automatic
    ? localNets.length ? "取消勾选任意网段后，将只共享所选网段。" : "暂未发现可自动共享的网段。发现后会自动共享。"
    : selection.size ? "仅共享所选网段，断开的网段将在恢复连接后生效。" : "不向对端共享本机局域网。";
}

$("choices").addEventListener("change", event => {
  const item = event.target;
  $("auto-share").checked = false;
  if (item.checked) selection.add(item.value);
  else selection.delete(item.value);
  editing = true;
  renderChoices();
});
$("auto-share").onchange = () => {
  editing = true;
  renderChoices();
};
$("clear-share").onclick = () => {
  editing = true;
  $("auto-share").checked = false;
  selection.clear();
  renderChoices();
};

function loadSelection(net) {
  editing = false;
  const hasSaved = net?.selected?.length > 0;
  $("auto-share").checked = net?.legacy ? !hasSaved : (net?.autoShare ?? true);
  selection = new Set(net?.selected || []);
  renderChoices();
}

function serverKey(server) {
  const value = server.trim().toLowerCase();
  return !value || value.includes(":") ? value : value + ":8756";
}

function looksLikeInvite() {
  return !$("create-network").checked && !$("lan-only").checked && /^NB-/i.test($("join-password").value.trim());
}

function showPasswordOption() {
  const hidden = !looksLikeInvite();
  $("original-password-label").hidden = hidden;
  if (hidden) $("original-password").checked = false;
}

function clearCredential() {
  $("join-password").value = "";
  showPasswordOption();
}

$("join-password").oninput = showPasswordOption;

function setupJoin(networks) {
  const field = $("join-server");
  const local = $("lan-only");
  const create = $("create-network");
  create.checked = false;
  const saved = new Map();
  for (const net of [...networks].sort((a, b) => Number(b.enabled) - Number(a.enabled))) {
    const key = serverKey(net.server);
    if (!saved.has(key)) saved.set(key, net);
  }
  const first = saved.values().next().value;
  field.value = first?.server || "";
  local.checked = Boolean(first && !first.server);
  $("servers").replaceChildren(...Array.from(saved.values()).filter(n => n.server)
    .map(n => new Option(n.name, n.server)));
  function showMode() {
    const lan = local.checked && !create.checked;
    field.disabled = lan;
    local.disabled = $("lan-label").hidden = create.checked;
    const password = $("join-password");
    password.disabled = $("password-label").hidden = create.checked;
    password.required = !create.checked;
    showPasswordOption();
    $("password-title").textContent = lan ? "网络口令" : "邀请码或网络口令";
    password.placeholder = "输入" + $("password-title").textContent;
    $("join-title").textContent = switching ? "切换网络" : create.checked ? "创建网络" : "加入网络";
    $("join-btn").textContent = create.checked ? "创建网络" : "连接网络";
    let hint = serverHint;
    if (lan) hint = "两台电脑须在同一局域网内并使用相同口令。此模式无法检查对方的口令。";
    if (create.checked) hint = "无需口令。创建后会生成一次性邀请码。不同网络彼此隔离，下次启动会自动连接。";
    $("join-hint").textContent = (switching ? "连接成功后会替换当前网络。" : "") + hint;
  }
  create.onchange = () => {
    $("join-password").value = "";
    showMode();
  };
  // 仅在明确切换到已保存的网络时恢复其共享范围，保留用户本次的手动修改。
  field.onchange = local.onchange = () => {
    showMode();
    const net = field.disabled ? saved.get("") : field.value.trim() && saved.get(serverKey(field.value));
    if (net && !editing) loadSelection(net);
  };
  showMode();
  loadSelection(first);
}

function ipv4Number(text) {
  const parts = text.split(".");
  if (parts.length !== 4 || parts.some(p => !/^(0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255)) return NaN;
  return parts.reduce((value, part) => value * 256 + Number(part), 0);
}

// 保留真实网段中的主机偏移量。不能只替换前三段，/23、/26 等网段也需要正确换算。
function accessIP(text, peer) {
  const ip = ipv4Number(text.trim());
  if (Number.isNaN(ip)) return { error: "请输入完整的 IPv4 地址" };
  let match;
  for (const [i, subnet] of peer.subnets.entries()) {
    const [base, bits] = subnet.split("/");
    const size = 2 ** (32 - Number(bits));
    const offset = ip - ipv4Number(base);
    if (!(offset >= 0 && offset < size)) continue;
    if (offset === 0 || offset === size - 1) return { error: "请输入设备 IP，不能使用网络或广播地址" };
    if (!match || size < match.size) match = { size, offset, bits, target: peer.accessSubnets?.[i] };
  }
  if (!match) return { error: "该 IP 不在这台电脑共享的网段内" };
  const [base, bits] = (match.target || "").split("/");
  const start = ipv4Number(base);
  if (bits !== match.bits || start % match.size !== 0) return { error: "该网段暂不可用" };
  const value = start + match.offset;
  return { ip: [24, 16, 8, 0].map(shift => (value >>> shift) & 255).join(".") };
}

async function copyText(button, text) {
  const action = button.onclick;
  const original = button.dataset.label ||= button.textContent;
  let result;
  try {
    await navigator.clipboard.writeText(text);
    result = "已复制";
  } catch {
    result = "请手动复制";
  }
  if (button.onclick !== action) return;
  button.textContent = result;
  clearTimeout(button.restore);
  button.restore = setTimeout(() => { button.textContent = original; }, 1400);
}

function updateAccess(group, peer) {
  const cell = group.rows[0].cells[4];
  const key = JSON.stringify([peer.subnets, peer.accessSubnets]);
  if (cell.dataset.key === key) return;
  cell.dataset.key = key;
  cell.replaceChildren();
  let mapped = false;
  if (!peer.subnets.length) cell.textContent = "无";
  for (const [i, subnet] of peer.subnets.entries()) {
    const target = peer.accessSubnets?.[i];
    const line = document.createElement("div");
    line.className = "subnet";
    const source = document.createElement("span");
    source.textContent = subnet;
    line.append(source);
    if (!target) {
      const note = document.createElement("span");
      note.className = "danger";
      note.textContent = "暂不可用";
      line.append(note);
    } else if (target !== subnet) {
      mapped = true;
      const dest = document.createElement("b");
      dest.textContent = target;
      const copy = document.createElement("button");
      copy.type = "button";
      copy.className = "link";
      copy.textContent = "复制网段";
      copy.onclick = () => copyText(copy, target);
      line.append(" → ", dest, copy);
    }
    cell.append(line);
  }
  if (!mapped) {
    if (group.rows.length > 1) group.deleteRow(1);
    return;
  }
  if (group.rows.length === 1) {
    const tool = group.insertRow().insertCell();
    tool.colSpan = 5;
    tool.className = "tool-cell";
    tool.append($("ip-tool").content.cloneNode(true));
  }
  const input = group.querySelector("input");
  const output = group.querySelector("output");
  const copy = group.querySelector(".ip-tool button");
  // 面板共用一个表单，换算框内按回车不能触发保存共享设置。
  input.onkeydown = event => { if (event.key === "Enter") event.preventDefault(); };
  input.oninput = () => {
    const { ip, error } = input.value.trim() ? accessIP(input.value, peer) : {};
    output.classList.toggle("danger", Boolean(error));
    output.textContent = error || ip || "";
    copy.hidden = !ip;
    copy.textContent = "复制 IP";
    copy.onclick = ip ? () => copyText(copy, ip) : null;
  };
  input.oninput();
}

function renderPeers(peers) {
  const table = $("peers");
  const mapped = peers.some(p => p.accessSubnets?.some((s, i) => s && s !== p.subnets[i]));
  $("subnet-heading").textContent = mapped ? "真实网段 → 访问网段" : "对端网段";
  // 状态每 2.5 秒刷新，服务端的设备顺序也会变化。复用每台电脑的行，保留输入和焦点。
  const groups = new Map(Array.from(table.tBodies, group => [group.dataset.fp, group]));
  let direct = false;
  for (const peer of peers) {
    let group = groups.get(peer.fp);
    if (!group) {
      group = table.createTBody();
      group.dataset.fp = peer.fp;
      const row = group.insertRow();
      for (const header of table.tHead.rows[0].cells) row.insertCell().dataset.label = header.textContent;
    }
    groups.delete(peer.fp);
    const [name, vip, tunnel, handshake] = group.rows[0].cells;
    name.textContent = peer.name || "未命名";
    vip.textContent = peer.virtualIp;
    tunnel.textContent = peer.online
      ? (peer.path === "direct" ? "直连" : "中继")
      : (peer.handshakeAgeSec < 0 ? "等待握手" : "离线");
    tunnel.classList.toggle("ok", peer.online);
    handshake.textContent = peer.handshakeAgeSec < 0 ? "尚未握手" : peer.handshakeAgeSec + " 秒前";
    group.rows[0].cells[4].dataset.label = "对端网段";
    updateAccess(group, peer);
    if (peer.subnets.some((s, i) => peer.accessSubnets?.[i] === s)) direct = true;
  }
  for (const group of groups.values()) group.remove();
  $("access-hint").hidden = !direct;
  $("access-hint").textContent = mapped
    ? "未映射的可用网段仍可用设备的真实 IP 访问。"
    : "对端在线且网段可用时，可直接使用对方设备的真实 IP 访问。";
}

function renderNetwork(net) {
  const states = {
    connected: "服务器已连接",
    connecting: "正在连接服务器",
    unreachable: "服务器无法连接",
    lan: "仅局域网"
  };
  const badge = $("server-state");
  badge.textContent = net.running ? (states[net.serverState] || "连接中")
    : net.enabled ? "正在自动重连" : "已停用";
  badge.classList.toggle("ok", net.running && net.serverState === "connected");
  $("disable-btn").hidden = !net.enabled;
  $("enable-btn").hidden = net.running;
  $("enable-btn").textContent = net.error || net.enabled ? "重试" : "启用";
  $("vip").textContent = net.running ? net.virtualIp : "未启用";
  $("server").textContent = net.server || "仅局域网";
  $("shared").textContent = net.mySubnets.join("\n") || "无";
  $("routes").textContent = net.routes.join("\n") || "无";
  let issue = net.error || "";
  if (net.code === "password" && !net.independent) issue = "网络口令错误。\n请点击「切换网络」，重新输入服务端设置的口令。";
  feedback("network-error", issue, true, net.detail);
  if (net.error && net.error === $("message").textContent) message("");
  $("devices").hidden = !net.running;
  $("online").textContent = net.peers.filter(p => p.online).length + " 台在线";
  $("peer-list").hidden = !net.peers.length;
  $("empty").hidden = net.peers.length > 0;
  $("empty").textContent = net.independent
    ? "等待另一台电脑使用同一服务器地址和邀请码加入。"
    : net.server ? "等待另一台电脑使用相同的服务器和口令加入。"
      : "请确认另一台电脑在同一局域网内，并使用相同的口令。";
  renderPeers(net.peers);
}

function render(status, subnets, manualOnly = []) {
  manualNets = manualOnly;
  localNets = subnets;
  $("node-info").textContent = status.nodeName;
  $("platform").textContent = status.fake ? "模拟模式，不转发局域网流量" : status.platform;
  renderNetworks(status.networks);
}

function renderNetworks(networks) {
  const net = networks.find(n => !n.legacy) || null;
  if (!net || net.server !== current?.server) switching = false;
  current = net;
  const joining = !current || switching;
  const key = JSON.stringify([switching, networks.map(n => [n.name, n.server, n.legacy])]);
  const independent = !joining && current.independent && current.server && current.enabled;
  if (!independent || firstInviteServer !== serverKey(current.server)) firstInviteServer = "";
  $("invite-btn").hidden = !independent || !current.running || current.serverState !== "connected";
  if ($("invite-btn").hidden || key !== viewKey) closeInvite();
  else if (!$("invite-panel").hidden && current.invitePending === false) {
    closeInvite();
    if ($("message-box").hidden) message("邀请码已使用或失效。需要时可再次邀请。");
  }
  if (viewKey !== key) {
    viewKey = key;
    renderPeers([]);
    $("join-card").hidden = $("join-btn").hidden = !joining;
    $("network").hidden = $("save-btn").hidden = joining;
    $("cancel-switch-btn").hidden = !switching;
    $("devices").hidden = true;
    $("join-server").required = $("join-password").required = joining;
    clearCredential();
    if (joining) setupJoin(networks);
    else editing = false;
  }
  if (!joining) renderNetwork(current);
  if (!joining && !editing) loadSelection(current);
  else renderChoices();
  panel.hidden = false;
}

async function refresh() {
  if (pending) return;
  const id = ++revision;
  clearTimeout(timer);
  try {
    const [status, local] = await Promise.all([request("status"), request("localnets")]);
    if (id !== revision) return;
    render(status, local.subnets, local.manualOnly);
    $("offline").hidden = true;
    $("controls").disabled = false;
    if ($("diagnostics").open) refreshLogs();
    // 仅在本次创建的独立网络首次连上服务器后生成，轮询和普通重连不使已发出的码失效。
    if (firstInviteServer && !$("invite-btn").hidden) {
      firstInviteServer = "";
      await perform(invite);
    }
  } catch {
    if (id !== revision) return;
    $("invite-btn").hidden = true;
    closeInvite();
    $("offline").hidden = false;
    $("controls").disabled = true;
  } finally {
    if (id === revision) timer = setTimeout(refresh, 2500);
  }
}

async function refreshLogs() {
  const box = $("logs");
  try {
    const logs = await request("logs");
    const bottom = box.scrollHeight - box.scrollTop - box.clientHeight < 10;
    box.textContent = (logs || []).map(l =>
      new Date(l.time).toLocaleTimeString() + " [" + l.level + "] " + l.msg + " " + (l.attrs || []).join(" ")
    ).join("\n") || "暂无日志";
    if (bottom) box.scrollTop = box.scrollHeight;
  } catch {
    box.textContent = "无法读取日志。";
  }
}
$("diagnostics").ontoggle = () => { if ($("diagnostics").open) refreshLogs(); };

async function perform(task) {
  if (pending) return;
  pending = true;
  ++revision;
  clearTimeout(timer);
  $("controls").disabled = true;
  message(task === join ? "正在连接网络…" : task === invite ? "正在生成邀请码…" : "正在处理…");
  try {
    if (await task() !== false) editing = false;
    message("");
  } catch (err) {
    if (err instanceof TypeError || err instanceof SyntaxError) {
      message("无法读取本机客户端的响应。请确认 NetBridge 仍在运行。", true, err.message);
    } else {
      message(err.message, true, err.detail);
    }
  } finally {
    pending = false;
    await refresh();
  }
}

function confirmPin(server, pin) {
  const dialog = $("pin-dialog");
  $("pin-server").textContent = server;
  $("pin-value").textContent = pin;
  dialog.returnValue = "cancel";
  message("");
  dialog.showModal();
  return new Promise(resolve => {
    dialog.addEventListener("close", () => resolve(dialog.returnValue === "trust"), { once: true });
  });
}

async function join() {
  const create = $("create-network").checked;
  const lan = !create && $("lan-only").checked;
  const server = lan ? "" : $("join-server").value.trim();
  const password = $("join-password").value;
  if (!server && !lan) throw new Error("请填写服务器地址。");
  if (!create && !password.trim()) throw new Error("请输入" + $("password-title").textContent + "。");
  const body = { server };
  if (create) body.create = true;
  else if (looksLikeInvite() && !$("original-password").checked) body.invite = password;
  else body.password = password;
  if (switching) body.replace = true;
  if ($("auto-share").checked) body.autoShare = true;
  else body.subnets = [...selection];
  try {
    await request("networks", "POST", body);
  } catch (err) {
    if (!err.pin || !server) throw err;
    if (!await confirmPin(server, err.pin)) return false;
    message(create ? "正在创建网络…" : "正在验证并建立连接…");
    await request("networks", "POST", { ...body, pin: err.pin });
  } finally {
    clearCredential();
  }
  switching = false;
  firstInviteServer = create ? serverKey(server) : "";
}

function networkPath() {
  return "networks/" + encodeURIComponent(current.name);
}

function closeInvite() {
  if ($("invite-panel").hidden) return;
  clearTimeout(inviteTimer);
  $("invite-panel").hidden = true;
  $("invite-code").textContent = "";
  $("invite-server").textContent = "";
  $("invite-expiry").textContent = "";
  $("copy-invite").onclick = null;
  $("invite-btn").textContent = "邀请设备";
}

async function invite() {
  closeInvite();
  const { code, server, expiresIn } = await request(networkPath() + "/invite", "POST", {});
  if (typeof code !== "string" || !code.startsWith("NB-") || !server || !Number.isFinite(expiresIn) || expiresIn <= 0) {
    throw new Error("未收到有效的邀请码，请检查服务端版本并重试。");
  }
  const expires = Date.now() + expiresIn * 1000;
  const expire = () => {
    closeInvite();
    if (!pending && $("message-box").hidden) message("邀请码已过期。需要时请重新邀请设备。");
  };
  $("invite-code").textContent = code;
  $("invite-server").textContent = server;
  const duration = expiresIn % 60 === 0 ? expiresIn / 60 + " 分钟" : expiresIn + " 秒";
  $("invite-expiry").textContent = "有效期 " + duration + "（" + new Date(expires).toLocaleTimeString() + " 截止）";
  $("invite-btn").textContent = "重新生成";
  const copy = $("copy-invite");
  copy.textContent = "复制邀请码";
  copy.onclick = () => Date.now() >= expires ? expire() : copyText(copy, $("invite-code").textContent);
  $("invite-panel").hidden = false;
  $("invite-panel").scrollIntoView?.({ block: "nearest" });
  inviteTimer = setTimeout(expire, expiresIn * 1000);
  return false; // 发出邀请不改变尚未保存的共享选项。
}

$("invite-btn").onclick = () => perform(invite);
$("close-invite").onclick = closeInvite;
window.addEventListener("pagehide", () => {
  clearCredential();
  closeInvite();
});
panel.onsubmit = event => {
  event.preventDefault();
  if (!current || switching) return perform(join);
  const autoShare = $("auto-share").checked;
  return perform(() => request(networkPath() + "/subnets", "POST", {
    autoShare, subnets: autoShare ? [] : [...selection]
  }));
};
$("switch-btn").onclick = () => {
  switching = true;
  message("");
  renderNetworks([current]);
  $("join-server").select();
};
$("cancel-switch-btn").onclick = () => {
  switching = false;
  message("");
  renderNetworks([current]);
  $("switch-btn").focus();
};
$("enable-btn").onclick = () => perform(() => request(networkPath() + "/enabled", "POST", {enabled:true}));
$("disable-btn").onclick = () => perform(() => request(networkPath() + "/enabled", "POST", {enabled:false}));
$("leave-btn").onclick = () => {
  const credential = current.independent ? "新的邀请码" : "口令";
  if (confirm("退出后将删除本机当前网络配置，重新连接需要再次核对指纹并输入" + credential + "。确定退出？")) {
    perform(() => request(networkPath(), "DELETE"));
  }
};
refresh();
