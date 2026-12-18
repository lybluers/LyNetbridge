// Windows 构建后运行。Playwright 使用已安装的 Chromium，也可通过 CHROMIUM_EXECUTABLE_PATH 指定。
// npm exec --offline --yes --ignore-scripts --package=playwright@1.61.1 -- node --test tests/join_browser.js
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const net = require("node:net");
const { once } = require("node:events");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { spawn } = require("node:child_process");
const { chromium } = require(require.resolve("playwright", { paths: [__dirname, ...process.env.PATH.split(path.delimiter)] }));
const build = process.env.NB_BUILD_DIR ? path.resolve(process.env.NB_BUILD_DIR) : path.resolve(__dirname, "../build");

test("浏览器实测连接诊断、旧配置、指纹确认、切换、创建独立网络及两台电脑通过邀请码互连", { timeout: 90000 }, async t => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "netbridge-browser-"));
  const children = [];
  let browser;
  t.after(async () => {
    try {
      await browser?.close();
    } finally {
      for (const { child, closed } of children.reverse()) {
        if (child.exitCode === null) child.kill();
        await closed;
      }
      // 只删除本测试新建的配置和身份文件。
      for (const name of ["client", "guest", "first", "second"]) {
        const dir = path.join(work, name);
        if (!fs.existsSync(dir)) continue;
        const file = name === "client" || name === "guest" ? "config.json" : "identity.json";
        fs.rmSync(path.join(dir, file), { force: true });
        fs.rmdirSync(dir);
      }
      fs.rmdirSync(work);
    }
  });

  function start(exe, args, pattern, password) {
    const env = { ...process.env, NETBRIDGE_PASSWORD: password || "" };
    const child = spawn(path.join(build, exe), args,
      { cwd: work, env, windowsHide: true, stdio: ["ignore", "ignore", "pipe"] });
    children.push({ child, closed: new Promise(resolve => child.once("close", resolve)) });
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(exe + " startup timeout")), 15000);
      child.once("error", reject);
      child.once("close", code => reject(new Error(exe + " exited " + code)));
      let log = "";
      child.stderr.setEncoding("utf8").on("data", line => {
        log += line;
        const match = log.match(pattern);
        if (match) {
          clearTimeout(timer);
          resolve(match.slice(1));
        }
      });
    });
  }
  async function server(name, password = crypto.randomBytes(24).toString("hex")) {
    const [port, pin] = await start("netbridge-server.exe", ["-data", name, "-port", "0", "-status", "off", "-allow-create"],
      /TCP\/UDP=\S+:(\d+) SHA256=([0-9a-f]{64})/, password);
    return { addr: "127.0.0.1:" + port, pin, password };
  }
  // 第二台服务器的旧口令恰好与邀请码同形，仍应能手动选择按原口令连接。
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const group = () => Array.from(crypto.randomBytes(4), value => alphabet[value % alphabet.length]).join("");
  const first = await server("first");
  const second = await server("second", "NB-" + Array.from({ length: 4 }, group).join("-"));
  const key = crypto.generateKeyPairSync("x25519").privateKey.export({ format: "jwk" }).d;
  const config = path.join(work, "client", "config.json");
  const legacy = { name: "old", enabled: true, server: second.addr, sharedSubnets: ["192.168.1.0/24"] };
  fs.mkdirSync(path.dirname(config));
  fs.writeFileSync(config, JSON.stringify({
    nodeName: "browser-test", privateKey: Buffer.from(key, "base64url").toString("base64"), networks: [legacy]
  }));
  const read = () => fs.readFileSync(config, "utf8");
  const before = read();
  browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_EXECUTABLE_PATH });
  const errors = [];
  async function openClient(name) {
    const [url] = await start("netbridge.exe", ["-config", name, "-fake", "-no-window", "-ui", "127.0.0.1:0"],
      /ui=(http:\/\/127\.0\.0\.1:\d+) fake=true/);
    const client = await browser.newPage({ viewport: { width: 950, height: 680 } });
    client.setDefaultTimeout(10000);
    await client.route("**/*", route => new URL(route.request().url()).origin === url ? route.continue() : route.abort());
    client.on("pageerror", err => errors.push(err.message));
    await client.goto(url);
    return client;
  }
  const page = await openClient("client");
  const field = page.locator("#join-server");
  await field.waitFor();
  assert.equal(await page.locator("#join-title").innerText(), "加入网络");
  assert.equal(await field.inputValue(), second.addr);
  assert.ok(await field.isEditable());
  assert.equal(await page.locator("#auto-share").isChecked(), false);

  const message = page.locator("#message");
  const details = page.locator("#message-details");
  const detail = page.locator("#message-detail");
  async function connect(address, password) {
    await field.fill(address);
    await page.locator("#join-password").fill(password);
    await page.getByRole("button", { name: "连接网络", exact: true }).click();
  }
  async function checkCleared() {
    assert.equal(await message.innerText(), "");
    assert.ok(await details.isHidden());
    assert.equal(await detail.textContent(), "");
  }
  async function fullyVisible(...ids) {
    // 等待可能的自动滚动结束，不借助 locator.click() 的自动滚动掩盖超出窗口的问题。
    await page.waitForFunction(ids => ids.every(id => {
      const el = document.getElementById(id);
      const r = el.getBoundingClientRect();
      return r.height > 0 && r.top >= 0 && r.bottom <= innerHeight &&
        r.left >= 0 && r.right <= innerWidth && el.scrollWidth <= el.clientWidth;
    }), ids);
  }

  // 本机随机端口仅响应普通 HTTP，稳定复现服务器端口填错导致的加密握手失败。
  const plain = net.createServer(socket => {
    socket.once("data", () => socket.end("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"));
  });
  plain.listen(0, "127.0.0.1");
  await once(plain, "listening");
  try {
    const password = crypto.randomBytes(24).toString("hex");
    const port = plain.address().port;
    await connect("127.0.0.1:" + port, password);
    await details.waitFor();
    await page.locator("#controls:enabled").waitFor();
    const hint = await message.innerText();
    assert.ok(hint.includes("127.0.0.1") && hint.includes(String(port)));
    assert.match(hint, /加密|安全连接/);
    assert.match(hint, /确认|检查|核对/);
    assert.doesNotMatch(hint, /dial tcp|i\/o timeout|first record|handshake|wsarecv|connectex/i);
    assert.equal(await details.getAttribute("open"), null);
    assert.ok(await detail.isHidden());
    await fullyVisible("message-box", "join-btn");
    await details.locator("summary").click();
    await detail.waitFor();
    await fullyVisible("message-box", "message-detail", "join-btn");
    const raw = await detail.innerText();
    assert.match(raw, /first record does not look like a TLS handshake/i);
    assert.ok(!raw.includes(password) && !hint.includes(password));
    assert.ok(read() === before);
    await field.fill(first.addr);
    await checkCleared();
  } finally {
    await new Promise(resolve => plain.close(resolve));
  }

  async function confirmPin(client, target, cancel = false) {
    const dialog = client.getByRole("dialog");
    await dialog.waitFor();
    assert.equal(await dialog.locator("#pin-server").innerText(), target.addr);
    assert.equal(await dialog.locator("#pin-value").innerText(), target.pin);
    await dialog.getByRole("button", { name: cancel ? "取消" : "一致，信任并继续" }).click();
    await client.locator("#controls:enabled").waitFor();
  }
  async function submit(target, password, cancel = false) {
    await connect(target.addr, password);
    await confirmPin(page, target, cancel);
    if (!cancel && password !== target.password) assert.match(await message.innerText(), /口令错误/);
  }
  async function connected(target) {
    await page.locator("#network").waitFor();
    await checkCleared();
    assert.equal(await page.locator("#server-state").innerText(), "服务器已连接");
    assert.equal(await page.locator("#server").innerText(), target.addr);
    const saved = JSON.parse(read());
    assert.deepEqual(saved.archived, [legacy]);
    assert.equal(saved.networks.length, 1);
    assert.equal(saved.networks[0].pin, target.pin);
    assert.deepEqual(saved.networks[0].sharedSubnets, legacy.sharedSubnets);
  }
  await submit(first, first.password, true);
  assert.ok(read() === before);
  await submit(first, "wrong");
  assert.ok(read() === before);
  await submit(first, first.password);
  await connected(first);
  const joined = read();
  await page.locator("#switch-btn").click();
  await submit(second, "wrong");
  assert.ok(read() === joined);
  await page.locator("#cancel-switch-btn").click();
  await connected(first);
  await page.locator("#switch-btn").click();
  await field.fill(second.addr);
  await page.locator("#join-password").fill(second.password);
  await page.getByRole("checkbox", { name: "这是原网络口令" }).check();
  await page.locator("#join-btn").click();
  await confirmPin(page, second);
  await connected(second);
  assert.equal(await page.locator("#original-password").isChecked(), false);
  assert.ok(await page.locator("#invite-btn").isHidden());

  // A 切换到新建的独立网络。首个邀请码自动显示，再次生成会使该码失效。
  await page.locator("#switch-btn").click();
  await page.locator("#create-network").check();
  assert.ok(await page.locator("#join-password").isHidden());
  await field.fill(first.addr);
  await page.getByRole("button", { name: "创建网络", exact: true }).click();
  await confirmPin(page, first);
  const invite = page.locator("#invite-code");
  await invite.waitFor();
  await connected(first);
  await fullyVisible("invite-panel", "invite-code", "copy-invite");
  const address = await page.locator("#invite-server").innerText();
  assert.equal(address, first.addr);
  const oldCode = await invite.innerText();
  await page.getByRole("button", { name: "重新生成" }).click();
  await page.locator("#controls:enabled").waitFor();
  const newCode = await invite.innerText();
  assert.ok(oldCode !== newCode && [oldCode, newCode].every(code => /^NB(-[A-Z0-9]{4}){4}$/.test(code)));

  // B 使用相同服务器地址和邀请码，错误不会泄露邀请码，也不会覆盖用户原有共享选择。
  const guest = await openClient("guest");
  await guest.locator("#join-server").fill(address);
  await guest.locator("#clear-share").click();
  async function joinByInvite(code) {
    await guest.locator("#join-password").fill(code);
    const original = guest.getByRole("checkbox", { name: "这是原网络口令" });
    assert.ok(await original.isVisible());
    assert.equal(await original.isChecked(), false);
    await guest.getByRole("button", { name: "连接网络", exact: true }).click();
    await confirmPin(guest, first);
    assert.equal(await guest.locator("#join-password").inputValue(), "");
  }
  await joinByInvite(oldCode);
  assert.match(await guest.locator("#message").innerText(), /邀请码/);
  assert.ok(!(await guest.locator("#message-box").textContent()).includes(oldCode));
  assert.equal(await guest.locator("#auto-share").isChecked(), false);
  assert.equal(await guest.locator("#choices input:checked").count(), 0);
  assert.ok(await invite.textContent() === newCode);
  await joinByInvite(newCode);
  await guest.locator("#network").waitFor();
  assert.equal(await guest.locator("#server").innerText(), address);
  assert.ok(await guest.locator("#invite-panel").isHidden());
  await message.filter({ hasText: "邀请码已使用或失效。需要时可再次邀请。" }).waitFor({ timeout: 20000 });
  assert.equal(await invite.textContent(), "");
  assert.ok(await page.locator("#invite-panel").isHidden());
  const savedGuest = fs.readFileSync(path.join(work, "guest", "config.json"), "utf8");
  for (const saved of [read(), savedGuest]) assert.ok(!saved.includes(oldCode) && !saved.includes(newCode));

  await Promise.all([page, guest].map(client =>
    client.locator("#online").filter({ hasText: /^1 台在线$/ }).waitFor({ timeout: 25000 })
  ));
  const left = await page.locator("#vip").innerText();
  const right = await guest.locator("#vip").innerText();
  assert.notEqual(left, right);
  const peerIP = "#peers tbody tr:first-child td:nth-child(2)";
  assert.equal(await page.locator(peerIP).innerText(), right);
  assert.equal(await guest.locator(peerIP).innerText(), left);
  assert.deepEqual(errors, []);
});
