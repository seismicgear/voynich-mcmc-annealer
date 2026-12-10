"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");

const MAX_RECEIPT_BYTES = 1024 * 1024;
const WINDOWS_SYSTEM = String.raw`\\?\GLOBALROOT\SystemRoot`;
const POWERSHELL = WINDOWS_SYSTEM + String.raw`\System32\WindowsPowerShell\v1.0\powershell.exe`;

function hostEnvironment() {
  const env = {};
  for (const key of ["HOME", "USER", "LOGNAME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"]) {
    if (typeof process.env[key] === "string") env[key] = process.env[key];
  }
  env.PYTHONUTF8 = "1";
  env.PYTHONUNBUFFERED = "1";
  if (process.platform === "win32") {
    env.SystemRoot = WINDOWS_SYSTEM;
    env.WINDIR = WINDOWS_SYSTEM;
    env.PATH = WINDOWS_SYSTEM + "\\System32";
    env.PSModulePath = WINDOWS_SYSTEM + "\\System32\\WindowsPowerShell\\v1.0\\Modules";
  } else {
    env.PATH = "/usr/bin:/bin";
    env.LANG = "C.UTF-8";
    env.HOME = os.homedir();
  }
  return env;
}

function protectedPosixExecutable(filename) {
  let current = filename;
  let leaf = true;
  for (;;) {
    const st = fs.lstatSync(current);
    if (st.isSymbolicLink() || st.uid !== 0 || (st.mode & 0o022) !== 0) {
      throw new Error("The installed custody tool lacks protected machine custody.");
    }
    if (leaf ? (!st.isFile() || st.nlink !== 1 || !(st.mode & 0o111)) : !st.isDirectory()) {
      throw new Error("The installed custody path has an invalid file type.");
    }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
    leaf = false;
  }
  return filename;
}

function receipt(executable, args, timeoutMs = 30_000) {
  return new Promise((resolve, reject) => {
    const child = spawn(executable, args, {
      env: hostEnvironment(), cwd: path.dirname(executable), stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true, shell: false,
    });
    let bytes = 0;
    const chunks = [];
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) reject(error); else resolve(value);
    };
    const timer = setTimeout(() => {
      child.kill();
      finish(new Error("The custody operation exceeded its time limit."));
    }, timeoutMs);
    child.stdout.on("data", chunk => {
      bytes += chunk.length;
      if (bytes > MAX_RECEIPT_BYTES) {
        child.kill();
        finish(new Error("The custody receipt exceeded its size limit."));
      } else chunks.push(chunk);
    });
    // Errors can identify protected state. The GUI needs a bounded failure,
    // not a copy of custodian diagnostics or argument paths.
    child.stderr.on("data", () => {});
    child.once("error", () => finish(new Error("The installed custody tool is unavailable.")));
    child.once("close", code => {
      if (code !== 0) return finish(new Error("Current release custody denied this operation."));
      try {
        const result = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (!result || typeof result !== "object" || Array.isArray(result)) throw new Error();
        finish(null, result);
      } catch {
        finish(new Error("The custody tool returned an invalid receipt."));
      }
    });
  });
}

async function installedExecutable(resourcesPath, packaged) {
  if (process.platform === "win32") {
    const script = packaged
      ? path.join(resourcesPath, "custody", "Custody-Host.ps1")
      : path.join(__dirname, "Custody-Host.ps1");
    const result = await receipt(POWERSHELL, [
      "-NoLogo", "-NoProfile", "-NonInteractive", "-File", script,
    ]);
    const value = result.executable;
    if (typeof value !== "string" || !path.win32.isAbsolute(value) ||
        !value.toLowerCase().endsWith("\\ki\\voynich\\bin\\voynich-custodian.exe") ||
        /[\x00-\x1f]/.test(value)) {
      throw new Error("The machine custody installation could not be resolved.");
    }
    return value;
  }
  const filename = process.platform === "darwin"
    ? "/Library/Application Support/KI/Voynich/bin/voynich-custodian"
    : process.platform === "linux" ? "/usr/libexec/ki/voynich-custodian" : null;
  if (!filename) throw new Error("This platform has no installed custody provider.");
  return protectedPosixExecutable(filename);
}

async function launchBackend(bundle, entry, resourcesPath, packaged) {
  const tool = await installedExecutable(resourcesPath, packaged);
  const resolved = await receipt(tool, ["release-resolve", bundle]);
  if (typeof resolved.installed_bundle !== "string" ||
      !path.isAbsolute(resolved.installed_bundle) ||
      typeof resolved.manifest_sha512 !== "string" ||
      !/^[0-9a-f]{128}$/.test(resolved.manifest_sha512)) {
    throw new Error("The current admitted backend installation is unavailable.");
  }
  if (process.platform !== "win32") protectedPosixExecutable(tool);
  return spawn(tool, [
    "release-launch", resolved.installed_bundle, entry, "--",
    "--no-browser", "--port", "0", "--desktop-capability-stdin",
  ], {
    env: hostEnvironment(), cwd: path.dirname(tool), stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true, shell: false,
  });
}

async function verifyBundle(bundlePath) {
  const tool = await installedExecutable("", false);
  return receipt(tool, ["release-verify", path.resolve(bundlePath)]);
}

module.exports = { launchBackend, verifyBundle, installedExecutable, hostEnvironment };
