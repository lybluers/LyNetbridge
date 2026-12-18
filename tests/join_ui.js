// npm exec --yes --ignore-scripts --package=jsdom@26.1.0 -- node --test tests/join_ui.js
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { JSDOM } = require(require.resolve("jsdom", { paths: [__dirname, ...process.env.PATH.split(path.delimiter)] }));

const flush = () => new Promise(resolve => setImmediate(resolve));
const office = "192.168.1.0/24";
const home = "192.168.2.0/24";
const previous = { legacy: true, name: "office", server: "office.example", enabled: true, selected: [office] };

// 只模拟 API 和 jsdom 未实现的原生对话框，表单提交、轮询刷新与各项事件交给实际页面。
async function page(t, networks = []) {
  const read = file => fs.readFileSync(path.join(__dirname, "../internal/apiserver/static", file), "utf8");
  const { window } = new JSDOM(read("index.html"), { runScripts: "outside-only" });
  t.after(() => window.close());
  const $ = id => window.document.getElementById(id);
  const status = { nodeName: "test", networks };
  const posts = [];
  const replies = [];
  window.fetch = async (url, options) => {
    if (url === "/api/status") return { ok: true, json: () => status };
    if (url === "/api/localnets") return { ok: true, json: () => ({ subnets: [office, home] }) };
    posts.push([url, options.method, JSON.parse(options.body)]);
    const [code, data] = replies.shift() || [400, { error: "口令错误" }];
    return { ok: code === 200, status: code, json: () => data };
  };
  const dialog = $("pin-dialog");
  dialog.showModal = () => { dialog.open = true; };
  const answer = async value => {
    assert.equal(dialog.open, true);
    dialog.returnValue = value;
    dialog.open = false;
    dialog.dispatchEvent(new window.Event("close"));
    await flush();
  };
  const server = addr => {
    $("join-server").value = addr;
    $("join-server").dispatchEvent(new window.Event("input"));
    $("join-server").dispatchEvent(new window.Event("change"));
  };
  const enter = password => {
    $("join-password").value = password;
    $("join-password").dispatchEvent(new window.Event("input", { bubbles: true }));
  };
  const submit = async (password = "secret") => {
    enter(password);
    $("join-btn").click();
    await flush();
  };
  const checked = () => Array.from($("choices").querySelectorAll("input:checked"), el => el.value);
  window.eval(read("app.js") + "\nwindow.poll = refresh;");
  await flush();
  assert.equal($("panel").hidden, false);
  return { window, $, status, posts, replies, server, enter, submit, checked, answer, poll: window.poll };
}

test("新旧配置共用加入表单，预填地址可以修改，刷新保留输入与手动共享", async t => {
  for (const networks of [[], [previous]]) {
    const { $, server, checked, poll, submit, posts } = await page(t, networks);
    assert.equal($("join-title").textContent, "加入网络");
    assert.equal($("join-btn").textContent, "连接网络");
    assert.doesNotMatch($("join-card").textContent, /迁移|升级|归档/);
    assert.equal($("join-server").value, networks.length ? previous.server : "");
    assert.equal($("join-server").readOnly, false);
    assert.equal($("auto-share").disabled, false);
    assert.deepEqual(checked(), networks.length ? [office] : [office, home]);
    server("other.example");
    $("join-password").value = "typing";
    await poll();
    assert.equal($("join-server").value, "other.example");
    assert.equal($("join-password").value, "typing");
    await submit();
    const sharing = networks.length ? { subnets: [office] } : { autoShare: true };
    assert.deepEqual(posts, [["/api/networks", "POST", { server: "other.example", password: "secret", ...sharing }]]);
    assert.equal($("join-password").value, "");
    assert.equal($("message").textContent, "口令错误");
    assert.equal($("join-server").value, "other.example");
    assert.deepEqual(checked(), networks.length ? [office] : [office, home]);
  }
});

test("多条地址优先启用记录，选历史地址带入对应网段，手动调整优先", async t => {
  const { $, server, checked, submit, posts, poll } = await page(t, [
    { ...previous, name: "disabled", enabled: false, server: "OFFICE.example:8756", selected: [home] },
    previous,
    { ...previous, name: "home", server: "home.example:9000", selected: [home] },
    { ...previous, name: "local", server: "", selected: null }
  ]);
  assert.equal($("join-server").value, previous.server);
  assert.deepEqual(checked(), [office]);
  assert.deepEqual(Array.from($("join-server").list.options, el => el.value), [previous.server, "home.example:9000"]);
  server("home.example:9000");
  assert.deepEqual(checked(), [home]);
  server("OFFICE.EXAMPLE:8756");
  assert.deepEqual(checked(), [office]);
  $("clear-share").click();
  server("home.example:9000");
  await poll();
  assert.deepEqual(checked(), []);
  await submit();
  assert.deepEqual(posts[0][2].subnets, []);
  $("auto-share").click();
  await submit();
  assert.deepEqual(posts[1][2], { server: "home.example:9000", password: "secret", autoShare: true });
});

test("仅局域网须明确选择，不会因清空服务器地址而共享更多网段", async t => {
  const { $, checked, server, submit, posts } = await page(t, [previous,
    { ...previous, name: "local", server: "", selected: null }]);
  server("");
  await submit();
  assert.equal(posts.length, 0);
  assert.deepEqual(checked(), [office]);
  server(previous.server);
  $("lan-only").click();
  assert.equal($("join-server").disabled, true);
  assert.deepEqual(checked(), [office, home]);
  await submit();
  assert.deepEqual(posts[0][2], { server: "", password: "secret", autoShare: true });
  $("lan-only").click();
  assert.equal($("join-server").disabled, false);
  assert.equal($("join-server").value, previous.server);
  assert.deepEqual(checked(), [office]);
});

const connected = {
  ...previous, name: "main", running: true, legacy: false, autoShare: false,
  mySubnets: [office], routes: [], peers: [], serverState: "connected"
};
const pin = "a".repeat(64);
const independent = { ...connected, server: "office.example:8756", independent: true };
const invitation = { code: "NB-ABCD-EFGH-JKLM-NPQR", expiresIn: 600, server: independent.server };

test("创建独立网络无需口令，确认指纹后仅在首次连上时自动生成邀请码", async t => {
  const { $, status, replies, answer, poll, posts, checked } = await page(t, [previous]);
  $("join-password").value = "do not send";
  $("create-network").click();
  assert.equal($("join-password").value, "");
  assert.equal($("password-label").hidden, true);
  assert.equal($("lan-only").disabled, true);
  assert.equal($("join-btn").textContent, "创建网络");
  assert.equal($("join-server").value, previous.server);
  assert.deepEqual(checked(), [office]);
  replies.push([409, { pin }], [409, { pin }], [200, { ok: "1" }], [200, invitation]);
  $("join-btn").click();
  await flush();
  await answer("cancel");
  const body = { server: previous.server, create: true, subnets: [office] };
  assert.deepEqual(posts, [["/api/networks", "POST", body]]);
  assert.equal($("create-network").checked, true);
  $("join-btn").click();
  await flush();
  status.networks = [{ ...independent, serverState: "connecting" }];
  await answer("trust");
  assert.deepEqual(posts[2][2], { ...body, pin });
  assert.equal(posts.length, 3);
  assert.equal($("invite-btn").hidden, true);
  status.networks = [independent];
  await poll();
  await poll();
  assert.deepEqual(posts.slice(3), [["/api/networks/main/invite", "POST", {}]]);
  assert.equal($("invite-panel").hidden, false);
  assert.equal($("invite-code").textContent, invitation.code);
  assert.equal($("invite-server").textContent, independent.server);
  assert.match($("invite-expiry").textContent, /有效期 10 分钟/);
  status.networks = [{ ...independent, serverState: "unreachable" }];
  await poll();
  assert.equal($("invite-btn").hidden, true);
  assert.equal($("invite-code").textContent, "");
  status.networks = [independent];
  await poll();
  assert.equal(posts.length, 4);
  assert.equal($("invite-btn").hidden, false);
  assert.equal($("invite-panel").hidden, true);
});

test("切换到创建模式可从仅局域网恢复，未选服务器不能创建，首次发码失败可重试", async t => {
  const lan = { ...connected, server: "", serverState: "lan", selected: [] };
  const { $, status, replies, server, posts, answer } = await page(t, [lan]);
  $("switch-btn").click();
  assert.equal($("join-server").disabled, true);
  assert.equal($("password-title").textContent, "网络口令");
  $("create-network").click();
  assert.equal($("join-server").disabled, false);
  $("join-btn").click();
  await flush();
  assert.equal(posts.length, 0);
  server(independent.server);
  replies.push([409, { pin }], [200, { ok: "1" }], [400, { error: "服务端不支持邀请，请更新。" }], [200, invitation]);
  $("join-btn").click();
  await flush();
  status.networks = [independent];
  await answer("trust");
  assert.deepEqual(posts[1][2], { server: independent.server, create: true, subnets: [], replace: true, pin });
  assert.equal($("network").hidden, false);
  assert.match($("message").textContent, /请更新/);
  assert.equal($("invite-code").textContent, "");
  $("invite-btn").click();
  await flush();
  assert.equal($("invite-code").textContent, invitation.code);
  assert.equal($("message").textContent, "");
});

test("邀请码与旧口令共用密码框，原样提交并保留指纹验证和共享选项，加入后不自动发码", async t => {
  const { $, status, server, replies, answer, submit, posts } = await page(t);
  server(invitation.server);
  $("create-network").click();
  $("create-network").click();
  assert.equal($("password-label").hidden, false);
  assert.equal($("join-password").type, "password");
  assert.match($("password-title").textContent, /邀请码/);
  $("clear-share").click();
  replies.push([409, { pin }], [200, { ok: "1" }]);
  await submit(invitation.code);
  status.networks = [independent];
  await answer("trust");
  const body = { server: invitation.server, invite: invitation.code, subnets: [] };
  assert.deepEqual(posts.map(p => p[2]), [body, { ...body, pin }]);
  assert.equal($("join-password").value, "");
  assert.equal($("original-password-label").hidden, true);
  assert.equal($("original-password").checked, false);
  assert.equal($("invite-btn").hidden, false);
  assert.equal($("invite-panel").hidden, true);
});

test("NB- 前缀默认作为邀请码，明确勾选才按原口令发送，保留大小写、空格及指纹确认", async t => {
  const { $, enter, server, posts, replies, poll, answer } = await page(t);
  server(independent.server);
  const password = "  " + invitation.code.toLowerCase() + "  ";
  const original = $("original-password");
  const label = $("original-password-label");
  assert.equal(label.hidden, true);
  enter(password);
  assert.equal(label.hidden, false);
  assert.equal(original.checked, false);
  original.click();
  await poll();
  assert.equal(original.checked, true);
  replies.push([409, { pin }], [409, { pin }], [400, { error: "网络口令错误。" }]);
  $("join-btn").click();
  await flush();
  await answer("cancel");
  assert.equal(label.hidden, true);
  assert.equal(original.checked, false);
  enter(password);
  original.click();
  $("join-btn").click();
  await flush();
  await answer("trust");
  const body = { server: independent.server, password, autoShare: true };
  assert.deepEqual(posts.map(p => p[2]), [body, body, { ...body, pin }]);
  assert.equal(original.checked, false);
  assert.equal(label.hidden, true);
  enter(password);
  $("join-btn").click();
  await flush();
  assert.deepEqual(posts[3][2], { server: independent.server, invite: password, autoShare: true });
});

test("清空、切换到仅局域网或取消切换都重置口令选项，仅局域网始终按口令连接", async t => {
  const { $, enter, posts } = await page(t, [connected]);
  const original = $("original-password");
  const label = $("original-password-label");
  $("switch-btn").click();
  enter("NB-test");
  original.click();
  enter("");
  assert.equal(original.checked, false);
  assert.equal(label.hidden, true);
  enter("NB-test");
  original.click();
  $("cancel-switch-btn").click();
  assert.equal(original.checked, false);
  $("switch-btn").click();
  enter(invitation.code);
  original.click();
  $("lan-only").click();
  assert.equal(original.checked, false);
  assert.equal(label.hidden, true);
  $("join-btn").click();
  await flush();
  assert.deepEqual(posts[0][2], { server: "", password: invitation.code, replace: true, subnets: [office] });
});

test("服务端标记邀请码失效后自动清除，未展示邀请码时不弹出提示", async t => {
  const { $, replies, poll, status } = await page(t, [{ ...independent, invitePending: false }]);
  assert.equal($("message").textContent, "");
  status.networks[0].invitePending = true;
  replies.push([200, invitation]);
  $("invite-btn").click();
  await flush();
  await poll();
  assert.equal($("invite-code").textContent, invitation.code);
  status.networks[0].invitePending = false;
  await poll();
  assert.equal($("invite-panel").hidden, true);
  assert.equal($("invite-code").textContent, "");
  assert.equal($("copy-invite").onclick, null);
  assert.equal($("invite-btn").textContent, "邀请设备");
  assert.equal($("message").textContent, "邀请码已使用或失效。需要时可再次邀请。");
  $("switch-btn").click();
  $("cancel-switch-btn").click();
  await poll();
  assert.equal($("message").textContent, "");
});

test("邀请复制、重新生成、过期及关闭时清理敏感内容，不重置未保存的共享选择", async t => {
  const { window, $, checked, replies, poll } = await page(t, [independent]);
  let clipboard, expire;
  window.navigator.clipboard = { writeText: async text => { clipboard = text; } };
  const schedule = window.setTimeout;
  window.setTimeout = (fn, delay) => {
    if (delay === invitation.expiresIn * 1000) expire = fn;
    else return schedule(fn, delay);
  };
  $("clear-share").click();
  const issue = async data => {
    replies.push([200, data]);
    $("invite-btn").click();
    await flush();
  };
  await issue(invitation);
  await $("copy-invite").onclick();
  assert.equal(clipboard, invitation.code);
  const next = { ...invitation, code: "NB-ABCD-EFGH-JKLM-2345" };
  await issue(next);
  await poll();
  assert.equal($("invite-code").textContent, next.code);
  assert.equal($("copy-invite").textContent, "复制邀请码");
  assert.ok(!window.document.body.textContent.includes(invitation.code));
  await $("copy-invite").onclick();
  assert.equal(clipboard, next.code);
  expire();
  assert.equal($("invite-code").textContent, "");
  assert.equal($("copy-invite").onclick, null);
  assert.match($("message").textContent, /过期/);
  await issue(invitation);
  $("close-invite").click();
  assert.equal($("invite-panel").hidden, true);
  assert.equal($("invite-code").textContent, "");
  assert.deepEqual(checked(), []);
});

test("旧口令、仅局域网、停用、切换中或本机离线时不提供邀请", async t => {
  const { window, $, replies, poll, status } = await page(t, [connected]);
  assert.equal($("invite-btn").hidden, true);
  for (const net of [
    { ...independent, running: false }, { ...independent, enabled: false },
    { ...independent, server: "", serverState: "lan" }
  ]) {
    status.networks = [net];
    await poll();
    assert.equal($("invite-btn").hidden, true);
  }
  status.networks = [independent];
  await poll();
  replies.push([200, invitation], [200, invitation]);
  $("invite-btn").click();
  await flush();
  $("switch-btn").click();
  assert.equal($("invite-btn").hidden, true);
  assert.equal($("invite-code").textContent, "");
  $("cancel-switch-btn").click();
  $("invite-btn").click();
  await flush();
  assert.equal($("invite-code").textContent, invitation.code);
  window.fetch = async () => { throw new Error("offline"); };
  await poll();
  assert.equal($("invite-btn").hidden, true);
  assert.equal($("invite-code").textContent, "");
});

test("取消指纹确认不会再次提交，核对后使用相同地址和共享选项连接", async t => {
  const { $, posts, replies, answer, submit, status, server } = await page(t, [previous]);
  server("new.example");
  $("clear-share").click();
  replies.push([409, { pin }], [409, { pin }], [200, { ok: "1" }]);
  await submit();
  assert.equal($("pin-server").textContent, "new.example");
  assert.equal($("pin-value").textContent, pin);
  await answer("cancel");
  assert.equal(posts.length, 1);
  assert.equal($("join-password").value, "");
  assert.equal($("join-card").hidden, false);
  await submit();
  status.networks = [{ ...connected, server: "new.example", selected: [] }];
  await answer("trust");
  assert.deepEqual(posts[2][2], { server: "new.example", password: "secret", subnets: [], pin });
  assert.equal($("join-card").hidden, true);
  assert.equal($("network").hidden, false);
});

test("切换网络保留现有设置，轮询与错误后可重试，取消恢复当前连接", async t => {
  const { $, posts, submit, poll, checked, server } = await page(t, [connected]);
  $("switch-btn").click();
  assert.equal($("join-card").hidden, false);
  assert.equal($("devices").hidden, true);
  assert.equal($("join-server").value, connected.server);
  assert.deepEqual(checked(), [office]);
  server("new.example");
  $("clear-share").click();
  await poll();
  assert.equal($("join-server").value, "new.example");
  assert.deepEqual(checked(), []);
  await submit();
  assert.deepEqual(posts, [["/api/networks", "POST",
    { server: "new.example", password: "secret", subnets: [], replace: true }]]);
  assert.equal($("message").textContent, "口令错误");
  assert.equal($("join-card").hidden, false);
  $("cancel-switch-btn").click();
  assert.equal(posts.length, 1);
  assert.equal($("join-card").hidden, true);
  assert.equal($("devices").hidden, false);
  assert.equal($("server").textContent, connected.server);
  assert.equal($("message").textContent, "");
  assert.deepEqual(checked(), [office]);
});

test("切换时取消核对保留选择，再次提交同一地址成功后退出表单", async t => {
  const { $, posts, replies, answer, submit, poll, status } = await page(t, [connected]);
  $("switch-btn").click();
  $("auto-share").click();
  replies.push([409, { pin }], [409, { pin }], [200, { ok: "1" }]);
  await submit();
  await answer("cancel");
  await poll();
  assert.equal($("auto-share").checked, true);
  assert.equal($("join-card").hidden, false);
  await submit();
  status.networks = [{ ...connected, selected: [], autoShare: true }];
  await answer("trust");
  assert.deepEqual(posts[2][2], { server: connected.server, password: "secret", replace: true, autoShare: true, pin });
  assert.equal($("join-card").hidden, true);
  assert.equal($("network").hidden, false);
  assert.equal($("cancel-switch-btn").hidden, true);
  assert.equal($("save-btn").hidden, false);
});

test("切换到新服务器不自动放开共享，切换成功后退出再加入不带替换标记", async t => {
  const { $, posts, replies, answer, submit, server, checked, status, poll } =
    await page(t, [{ ...connected, selected: [], mySubnets: [] }]);
  $("switch-btn").click();
  server("other.example");
  assert.deepEqual(checked(), []);
  replies.push([409, { pin }], [200, { ok: "1" }]);
  await submit();
  status.networks = [{ ...connected, selected: [], server: "other.example:8756", mySubnets: [] }];
  await answer("trust");
  assert.deepEqual(posts[1][2], { server: "other.example", password: "secret", subnets: [], replace: true, pin });
  assert.equal($("server").textContent, "other.example:8756");
  assert.equal($("network").hidden, false);
  status.networks = [];
  await poll();
  assert.equal($("join-server").value, "");
  server("next.example");
  await submit();
  assert.deepEqual(posts[2][2], { server: "next.example", password: "secret", autoShare: true });
});

test("连接超时只显示中文处理建议，原始错误默认折叠，改地址后清空", async t => {
  const { $, replies, server, submit, poll } = await page(t);
  const detail = "dial tcp4 192.0.2.1:8756: i/o timeout";
  const error = "连接超时，服务器没有响应。尚未验证口令。\n请检查 TCP 8756 端口。";
  replies.push([400, { error, code: "tcp_timeout", detail }]);
  server("192.0.2.1");
  await submit();
  await poll();
  assert.match($("message").textContent, /TCP 8756/);
  assert.doesNotMatch($("message").textContent, /timeout/);
  assert.equal($("message-detail").textContent, detail);
  assert.equal($("message-details").open, false);
  assert.equal($("message-details").hidden, false);
  $("message-details").open = true;
  await poll();
  assert.equal($("message-details").open,true);
  server("127.0.0.1");
  assert.equal($("message").textContent, "");
  assert.equal($("message-details").hidden, true);
  assert.equal($("message-detail").textContent, "");
});

test("后台重连保留展开的详情，恢复后自动清空", async t => {
  const error="无法连接服务器。请检查 TCP 端口。";
  const { $, status, poll } = await page(t, [{...connected, running:false, error, code:"tcp_refused",detail:"connectex: refused"}]);
  assert.match($("network-error").textContent, /TCP/);
  assert.doesNotMatch($("network-error").textContent, /connectex/);
  assert.equal($("network-error-details").open,false);
  $("network-error-details").open = true;
  await poll();
  assert.equal($("network-error-details").open,true);
  status.networks = [connected];
  await poll();
  assert.equal($("network-error-details").hidden,true);
  assert.equal($("network-error-detail").textContent,"");
  assert.equal($("network-error").textContent,"");
});
