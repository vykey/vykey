// Builds the extension for Chromium browsers (dist/chrome) and Firefox
// (dist/firefox): same code, a manifest each.
//
//   pnpm run build            production build
//   pnpm run build -- --watch rebuild on change (development)

import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import * as esbuild from "esbuild";

const pkg = JSON.parse(readFileSync("package.json", "utf8"));
const watch = process.argv.includes("--watch");

// The extension ships with the app: same version as the Rust workspace.
const cargoVersion = /\[workspace\.package\][^[]*?\nversion = "([^"]+)"/.exec(readFileSync("../Cargo.toml", "utf8"))?.[1];
if (cargoVersion !== pkg.version) {
  console.error(`package.json version ${pkg.version} differs from Cargo.toml ${cargoVersion}`);
  process.exit(1);
}

/** Public key fixing the Chromium extension id balnjlpkceljlikpdhhchlpgengbfmel,
 * which the native messaging host allows (CHROMIUM_EXTENSION_IDS in
 * crates/vykey-bridge/src/lib.rs). The Chrome Web Store assigns its own. */
const CHROMIUM_KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7k5f2prZ/NMIOZGq3eHIFkNqMKKz4jVfxlBjZ270Xmo3lekoM/plx9+sBPF93SdMsjTnvZ5fC1K3RHiQcu7jiB73g9rv6q5BqTdOlup97qo07vXqjfajxjp5YSEwAVjmh3XcBcZTwrN+KY0kOqFH9caK8OakG+SbxCw2c1t2nSW4+WWjQL5QmmlmHs5g/U1Fl8e0G9HvxiPsDIW3gQu0WulMMmMt8dXcEbl8YMYy21XLf3JbnmTNqfg1KfcdGNqg8qVQu9/HoBZ2K5X/XWshfF29Bw+WxGkf00+ChFotg/g+3Fb/NjjNFgrAbGLCXezsGGfuYFmZ8O4ceNbWIJKlvQIDAQAB";

const FIREFOX_ID = "browser@vykey";

function manifest(target) {
  const m = {
    manifest_version: 3,
    name: "__MSG_extName__",
    description: "__MSG_extDescription__",
    version: pkg.version,
    default_locale: "en",
    icons: { 16: "icons/16.png", 32: "icons/32.png", 48: "icons/48.png", 128: "icons/128.png" },
    action: { default_popup: "popup.html", default_icon: { 16: "icons/16.png", 32: "icons/32.png" } },
    permissions: ["nativeMessaging", "storage"],
    host_permissions: ["<all_urls>"],
    content_scripts: [{ matches: ["<all_urls>"], js: ["content.js"], all_frames: true, run_at: "document_idle" }],
    // The inline menu (an iframe in the page) and what it loads, and the
    // field icon.
    web_accessible_resources: [
      { resources: ["menu.html", "menu.js", "style.css", "icons/32.png"], matches: ["<all_urls>"] },
    ],
    commands: {
      "fill-login": { suggested_key: { default: "Ctrl+Shift+L" }, description: "__MSG_commandFill__" },
    },
    content_security_policy: { extension_pages: "script-src 'self'; object-src 'none'" },
  };
  if (target === "chrome") {
    m.key = CHROMIUM_KEY;
    m.background = { service_worker: "background.js" };
    // WebCrypto X25519.
    m.minimum_chrome_version = "133";
  } else {
    m.background = { scripts: ["background.js"] };
    m.browser_specific_settings = { gecko: { id: FIREFOX_ID, strict_min_version: "130.0" } };
  }
  return m;
}

const entries = ["background", "content", "menu", "popup", "pair"].map((n) => `src/${n}.ts`);

for (const target of ["chrome", "firefox"]) {
  const out = `dist/${target}`;
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  cpSync("static", out, { recursive: true });
  cpSync("icons", `${out}/icons`, { recursive: true });
  writeFileSync(`${out}/manifest.json`, `${JSON.stringify(manifest(target), null, 2)}\n`);
  const options = {
    entryPoints: entries,
    outdir: out,
    bundle: true,
    format: "iife",
    target: target === "chrome" ? "chrome133" : "firefox130",
    minify: !watch,
    sourcemap: watch ? "inline" : false,
    legalComments: "none",
    logLevel: "info",
  };
  if (watch) await (await esbuild.context(options)).watch();
  else await esbuild.build(options);
}
