/*
 * Voynich Workbench — Electron shell.
 *
 * Spawns the PyInstaller backend (bundled under resources/backend),
 * waits for it to announce its URL, and opens it in a native window.
 * `--smoke` starts everything, verifies the page title, prints SMOKE OK
 * and exits — used by CI on all three platforms.
 */

const { app, BrowserWindow, dialog } = require("electron");
const { randomBytes } = require("crypto");
const { launchBackend } = require("./custody");
const path = require("path");

const SMOKE = process.argv.includes("--smoke");
const STARTUP_TIMEOUT_MS = 90_000;

let backend = null;
let quitting = false;

async function finish(code) {
  quitting = true;
  const child = backend;
  if (child && child.exitCode === null && child.signalCode === null) {
    await new Promise(resolve => {
      let settled = false;
      let forceTimer;
      let deadline;
      const closed = () => {
        if (settled) return;
        settled = true;
        clearTimeout(forceTimer);
        clearTimeout(deadline);
        child.removeListener("close", closed);
        resolve();
      };
      child.once("close", closed);
      forceTimer = setTimeout(() => {
        try { child.kill("SIGKILL"); } catch { closed(); }
      }, 2_000);
      deadline = setTimeout(closed, 4_000);
      try { child.kill("SIGTERM"); } catch { closed(); }
    });
  }
  backend = null;
  app.exit(code);
}

function backendBundle() {
  return app.isPackaged
    ? path.join(process.resourcesPath, "backend")
    : path.join(__dirname, "..", "dist", "backend");
}

async function startBackend() {
  const capability = randomBytes(32).toString("hex");
  const entry = process.platform === "win32" ? "VoynichWorkbench.exe" : "VoynichWorkbench";
  backend = await launchBackend(backendBundle(), entry, process.resourcesPath, app.isPackaged);
  return new Promise((resolve, reject) => {
    let ready = false;
    let buf = "";
    const timer = setTimeout(() => {
      backend.kill();
      reject(new Error("backend did not start within 90s"));
    }, STARTUP_TIMEOUT_MS);
    const onData = (chunk) => {
      buf = (buf + chunk.toString("utf8")).slice(-16_384);
      const m = buf.match(/Serving at (http:\/\/127\.0\.0\.1:(\d+))\//);
      if (m && !ready) {
        const port = Number(m[2]);
        if (!Number.isInteger(port) || port < 1 || port > 65535) return;
        ready = true;
        clearTimeout(timer);
        resolve({ url: m[1], capability });
      }
    };
    backend.stdout.on("data", onData);
    backend.stderr.on("data", onData);
    backend.once("error", () => {
      clearTimeout(timer);
      reject(new Error("the admitted backend could not be launched"));
    });
    backend.once("exit", () => {
      clearTimeout(timer);
      if (quitting) return;
      if (ready) app.quit();
      else reject(new Error("the admitted backend exited before local startup"));
    });
    backend.stdin.on("error", () => {
      clearTimeout(timer);
      if (!ready) reject(new Error("the local launch capability could not be delivered"));
    });
    backend.stdin.end(capability + "\n");
  });
}

const SPLASH = `data:text/html,${encodeURIComponent(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Voynich Workbench</title></head>
<body style="margin:0;display:flex;align-items:center;justify-content:center;
height:100vh;background:#e3d5b3;color:#8a3324;
font:small-caps 600 22px Georgia,serif;letter-spacing:1px">
Unrolling the manuscript&hellip;</body></html>`)}`;

async function createWindow() {
  const win = new BrowserWindow({
    width: 1280,
    height: 900,
    backgroundColor: "#e3d5b3",
    title: "Voynich Workbench",
    show: !SMOKE,
    webPreferences: {
      contextIsolation: true, nodeIntegration: false, sandbox: true,
      partition: "voynich-" + randomBytes(16).toString("hex"),
    },
  });
  win.setMenuBarVisibility(false);
  let backendOrigin = null;
  const allowedURL = value => {
    if (value === SPLASH) return true;
    try { return backendOrigin !== null && new URL(value).origin === backendOrigin; }
    catch { return false; }
  };
  win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  win.webContents.on("will-navigate", (event, url) => { if (!allowedURL(url)) event.preventDefault(); });
  const session = win.webContents.session;
  session.setPermissionRequestHandler((_webContents, _permission, callback) => callback(false));
  session.setPermissionCheckHandler(() => false);
  session.webRequest.onBeforeRequest((details, callback) => callback({ cancel: !allowedURL(details.url) }));
  await session.setProxy({ mode: "direct" });
  await win.loadURL(SPLASH);

  try {
    const { url, capability } = await startBackend();
    backendOrigin = url;
    await win.loadURL(url + "/#cap=" + capability);
    if (SMOKE) {
      const title = await win.webContents.executeJavaScript("document.title");
      if (String(title).includes("Voynich")) {
        console.log("SMOKE OK");
        await finish(0);
      } else {
        console.error(`SMOKE FAILED: unexpected title "${title}"`);
        await finish(1);
      }
    }
  } catch (err) {
    if (SMOKE) {
      console.error(`SMOKE FAILED: ${err.message}`);
      await finish(1);
    } else {
      dialog.showErrorBox("Voynich Workbench failed to start", String(err.message));
      app.quit();
    }
  }
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.whenReady().then(createWindow);
}

app.on("window-all-closed", () => app.quit());

app.on("will-quit", () => {
  quitting = true;
  if (backend && !backend.killed) {
    backend.kill();
  }
});
