// npm exec --yes --ignore-scripts --package=jsdom@26.1.0 -- node --test tests/access_ui.js
// 仅运行静态页面，接口与剪贴板均为模拟对象。
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { JSDOM } = require(require.resolve("jsdom", { paths: [__dirname, ...process.env.PATH.split(path.delimiter)] }));

function page(t) {
  const read = file => fs.readFileSync(path.join(__dirname, "../internal/apiserver/static", file), "utf8");
  const { window } = new JSDOM(read("index.html"), { runScripts: "outside-only" });
  t.after(() => window.close());
  window.fetch = () => new Promise(() => {});
  window.eval(read("app.js") + "\nwindow.ui = { accessIP, renderPeers };");
  window.document.getElementById("controls").disabled = false;
  return window;
}

test("换算保留主机位，拒绝无效、未安装、网络和广播地址", t => {
  const { accessIP } = page(t).ui;
  const peer = {
    subnets: ["192.168.2.0/23", "10.0.0.128/26", "10.0.1.0/24", "10.0.2.0/24"],
    accessSubnets: ["172.30.4.0/23", "192.168.80.64/26", "", "10.0.2.0/24"]
  };
  assert.equal(accessIP(" 192.168.3.77 ", peer).ip, "172.30.5.77");
  assert.equal(accessIP("192.168.2.255", peer).ip, "172.30.4.255");
  assert.equal(accessIP("10.0.0.132", peer).ip, "192.168.80.68");
  assert.equal(accessIP("10.0.2.5", peer).ip, "10.0.2.5");
  for (const ip of ["192.168.2.0", "192.168.3.255", "10.0.0.128", "10.0.0.191", "10.0.1.33",
    "10.0.0.200", "10.0.0.257", "10.0.0.013", "10.0", "::1", "10.0.0.140:80"]) {
    assert.ok(accessIP(ip, peer).error, ip);
  }
});

test("映射按设备独立显示，轮询不打断输入，路由变化后同步更新", async t => {
  const win = page(t);
  const { document, ui } = win;
  let clipboard;
  win.navigator.clipboard = { writeText: async text => { clipboard = text; } };
  const first = { fp: "a", name: "A", subnets: ["192.168.1.0/24"], accessSubnets: ["172.30.2.0/24"] };
  const second = { ...first, fp: "b", name: "B", accessSubnets: ["192.168.1.0/24"] };
  ui.renderPeers([first, second]);
  const row = document.querySelector("tbody[data-fp=a]");
  assert.equal(document.querySelectorAll(".ip-tool").length, 1);
  assert.match(row.textContent, /192\.168\.1\.0\/24 → 172\.30\.2\.0\/24/);
  await row.querySelector(".subnet button").onclick();
  assert.equal(clipboard, "172.30.2.0/24");
  const input = row.querySelector("input");
  const output = row.querySelector("output");
  const copy = row.querySelector(".ip-tool button");
  input.focus();
  input.value = "192.168.1.77";
  input.dispatchEvent(new win.Event("input"));
  assert.equal(input.dispatchEvent(new win.KeyboardEvent("keydown", { key: "Enter", cancelable: true })), false);
  assert.equal(output.textContent, "172.30.2.77");
  assert.equal(copy.hidden, false);
  await copy.onclick();
  assert.equal(clipboard, "172.30.2.77");
  ui.renderPeers([second, { ...first, online: true, handshakeAgeSec: 1 }]);
  assert.equal(document.activeElement, input);
  ui.renderPeers([{ ...first, accessSubnets: ["172.30.3.0/24"] }]);
  assert.equal(document.activeElement, input);
  assert.equal(output.textContent, "172.30.3.77");
  input.value = "10.1.1.1";
  input.dispatchEvent(new win.Event("input"));
  assert.equal(copy.hidden, true);
  ui.renderPeers([{ ...first, accessSubnets: [""] }]);
  assert.match(row.textContent, /暂不可用/);
  assert.equal(row.querySelector(".ip-tool"), null);
  ui.renderPeers([]);
  assert.equal(document.querySelectorAll("tbody").length, 0);
});
