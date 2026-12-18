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

test("浏览器实测连接失败提示与技术详情、旧配置加入、口令与指纹确认、取消和切换", { timeout: 90000 }, async t => {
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
      for (const name of ["client", "first", "second"]) {
        const dir = path.join(work, name);
        if (!fs.existsSync(dir)) continue;
        fs.rmSync(path.join(dir, name === "client" ? "config.json" : "identity.json"), { force: true });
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
  async function server(name) {
    const password = crypto.randomBytes(24).toString("hex");
    const [port, pin] = await start("netbridge-server.exe", ["-data", name, "-port", "0", "-status", "off"],
      /TCP\/UDP=\S+:(\d+) SHA256=([0-9a-f]{64})/, password);
    return { addr: "127.0.0.1:" + port, pin, password };
  }
  const first = await server("first"), second = await server("second");
  const key = crypto.generateKeyPairSync("x25519").privateKey.export({ format: "jwk" }).d;
  const config = path.join(work, "client", "config.json");
  const legacy = { name: "old", enabled: true, server: second.addr, sharedSubnets: ["192.168.1.0/24"] };
  fs.mkdirSync(path.dirname(config));
  fs.writeFileSync(config, JSON.stringify({
    nodeName: "browser-test", privateKey: Buffer.from(key, "base64url").toString("base64"), networks: [legacy]
  }));
  const read = () => fs.readFileSync(config, "utf8");
  const before = read();
  const [url] = await start("netbridge.exe", ["-config", "client", "-fake", "-no-window", "-ui", "127.0.0.1:0"],
    /ui=(http:\/\/127\.0\.0\.1:\d+) fake=true/);
  browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_EXECUTABLE_PATH });
  const page = await browser.newPage({ viewport: { width: 950, height: 680 } });
  page.setDefaultTimeout(10000);
  await page.route("**/*", route => new URL(route.request().url()).origin === url ? route.continue() : route.abort());
  const errors = [];
  page.on("pageerror", err => errors.push(err.message));
  await page.goto(url);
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

  async function submit(target, password, cancel = false) {
    await connect(target.addr, password);
    const dialog = page.getByRole("dialog");
    await dialog.waitFor();
    assert.equal(await dialog.locator("#pin-server").innerText(), target.addr);
    assert.equal(await dialog.locator("#pin-value").innerText(), target.pin);
    await dialog.getByRole("button", { name: cancel ? "取消" : "一致，信任并继续" }).click();
    await page.locator("#controls:enabled").waitFor();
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
  await submit(second, second.password);
  await connected(second);
  assert.deepEqual(errors, []);
});
