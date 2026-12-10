"use strict";

const path = require("node:path");
const { verifyBundle } = require("./custody");
const { Arch } = require("builder-util");

/** Admit the finished inner backend before Electron copies it into resources. */
module.exports = async function beforePack(context) {
  const project = path.resolve(context.packager.projectDir);
  if (project !== path.resolve(__dirname)) {
    throw new Error("Voynich packaging must use its selected desktop project");
  }
  const platform = { win32: "windows", darwin: "macos", linux: "linux" }[context.electronPlatformName];
  const architecture = { x64: "x86_64", arm64: "aarch64" }[Arch[context.arch]];
  if (!platform || !architecture || context.electronPlatformName !== process.platform) {
    throw new Error("Voynich release packaging requires its native supported target host");
  }
  const bundle = path.resolve(project, "..", "dist", "backend");
  const receipt = await verifyBundle(bundle);
  if (!receipt || receipt.schema !== "ki.voynich.release-verify.v1" || receipt.version !== 1 ||
      receipt.retained !== false || receipt.platform !== platform || receipt.architecture !== architecture ||
      path.resolve(receipt.bundle) !== bundle || !/^[0-9a-f]{128}$/.test(receipt.manifest_sha512)) {
    throw new Error("The finished backend is not a current authenticated release for this target");
  }
};
