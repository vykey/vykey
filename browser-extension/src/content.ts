// Content script: finds login fields, shows the vykey icon in the focused
// one and opens the inline menu under it. The menu is an extension page in
// an iframe: the web page can neither read the logins in it nor fake it.
// Credentials reach this script only after the user picked a login, and
// only for this frame's origin.

import { api } from "./api.ts";
import type { ToBackground, ToContent } from "./messages.ts";

const ICON_SIZE = 20;
const MENU_WIDTH = 300;

interface LoginFields {
  username?: HTMLInputElement;
  password?: HTMLInputElement;
}

const USERNAME_HINT = /user|login|e-?mail|mail|account|phone|identifier|логин|почт/i;
const NOT_TEXT = new Set([
  "hidden",
  "submit",
  "button",
  "reset",
  "checkbox",
  "radio",
  "file",
  "image",
  "range",
  "color",
  "date",
  "time",
  "number",
  "search",
]);

function isVisible(el: HTMLElement): boolean {
  const r = el.getBoundingClientRect();
  if (r.width < 4 || r.height < 4) return false;
  const style = getComputedStyle(el);
  return style.visibility !== "hidden" && style.display !== "none" && Number(style.opacity) > 0.05;
}

function usable(el: HTMLInputElement): boolean {
  return !el.disabled && !el.readOnly && !NOT_TEXT.has(el.type) && isVisible(el);
}

const isPassword = (el: HTMLInputElement) => el.type === "password";

function looksLikeUsername(el: HTMLInputElement): boolean {
  const auto = el.autocomplete.toLowerCase();
  if (auto.includes("username") || auto.includes("email") || el.type === "email") return true;
  const hints = [el.name, el.id, el.placeholder, el.getAttribute("aria-label") ?? ""].join(" ");
  return USERNAME_HINT.test(hints);
}

/** The login form `el` belongs to, if it is a login field. */
function loginFields(el: Element | null): LoginFields | null {
  if (!(el instanceof HTMLInputElement) || !usable(el)) return null;
  const scope: ParentNode = el.form ?? document;
  const inputs = [...scope.querySelectorAll("input")].filter(usable);
  const at = inputs.indexOf(el);
  if (isPassword(el)) {
    const username = inputs
      .slice(0, at)
      .reverse()
      .find((i) => !isPassword(i));
    return { username, password: el };
  }
  // A username field: the next field is the password, or (two-step logins
  // like Google's) it says it is one and the form has no password.
  const next = inputs[at + 1];
  if (next && isPassword(next)) return { username: el, password: next };
  if (looksLikeUsername(el) && !inputs.some(isPassword)) return { username: el };
  return null;
}

/** For the popup and the shortcut: the focused login form, else the first
 * visible one. */
function bestLoginFields(): LoginFields | null {
  const focused = loginFields(document.activeElement);
  if (focused) return focused;
  for (const pw of document.querySelectorAll("input[type=password]")) {
    const found = loginFields(pw);
    if (found) return found;
  }
  return null;
}

/** Sets a value the way typing does, so frameworks (React, Vue…) notice. */
function setValue(input: HTMLInputElement, value: string): void {
  input.focus();
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  if (setter) setter.call(input, value);
  else input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

// ---- icon and menu ----

/** The focused login field and its form. */
let field: HTMLInputElement | null = null;
let fields: LoginFields | null = null;
let iconHost: HTMLElement | null = null;
let menuHost: HTMLElement | null = null;
let menuFrame: HTMLIFrameElement | null = null;
let menuToken: string | null = null;
let hideTimer: ReturnType<typeof setTimeout> | undefined;

/** A fixed, unstyled host with a closed shadow root: page CSS cannot reach
 * in, page scripts cannot look in. */
function makeHost(tag: string): { host: HTMLElement; root: ShadowRoot } {
  const host = document.createElement(tag);
  host.style.cssText =
    "all: initial !important; position: fixed !important; z-index: 2147483647 !important; display: block !important;";
  const root = host.attachShadow({ mode: "closed" });
  document.documentElement.append(host);
  return { host, root };
}

function send(msg: ToBackground): Promise<unknown> {
  return api.runtime.sendMessage(msg).catch(() => undefined);
}

function place(): void {
  if (!field) return;
  const r = field.getBoundingClientRect();
  if (iconHost) {
    iconHost.style.setProperty("left", `${r.right - ICON_SIZE - 8}px`, "important");
    iconHost.style.setProperty("top", `${r.top + (r.height - ICON_SIZE) / 2}px`, "important");
  }
  if (menuHost) {
    const width = Math.max(MENU_WIDTH, Math.min(r.width, 380));
    const left = Math.min(r.left, window.innerWidth - width - 8);
    menuHost.style.setProperty("left", `${Math.max(8, left)}px`, "important");
    menuHost.style.setProperty("top", `${r.bottom + 4}px`, "important");
    menuHost.style.setProperty("width", `${width}px`, "important");
  }
}

function showIcon(): void {
  clearTimeout(hideTimer);
  if (!iconHost) {
    const { host, root } = makeHost("vykey-icon");
    root.innerHTML = `<style>
      button { all: initial; box-sizing: border-box; width: ${ICON_SIZE}px; height: ${ICON_SIZE}px;
        display: grid; place-items: center; cursor: pointer; border-radius: 5px; }
      button:hover { background: rgba(106, 88, 240, 0.14); }
      img { width: 16px; height: 16px; pointer-events: none; }
    </style><button type="button" title="vykey" aria-label="Fill with vykey"><img alt=""></button>`;
    const button = root.querySelector("button")!;
    root.querySelector("img")!.src = api.runtime.getURL("icons/32.png");
    // Keep the focus in the field.
    button.addEventListener("mousedown", (e) => e.preventDefault());
    button.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (menuHost) closeMenu();
      else void openMenu();
    });
    iconHost = host;
  }
  place();
}

function hideIcon(): void {
  iconHost?.remove();
  iconHost = null;
}

async function openMenu(): Promise<void> {
  const reply = (await send({ kind: "menu-open" })) as { token: string } | undefined;
  if (!reply || !field) return;
  closeMenu();
  menuToken = reply.token;
  const { host, root } = makeHost("vykey-menu");
  const frame = document.createElement("iframe");
  frame.src = `${api.runtime.getURL("menu.html")}#${reply.token}`;
  frame.setAttribute("allow", "clipboard-write");
  frame.style.cssText =
    "border: 0; width: 100%; height: 64px; display: block; color-scheme: normal; border-radius: 12px; box-shadow: 0 10px 30px rgba(0,0,0,.22);";
  root.append(frame);
  menuHost = host;
  menuFrame = frame;
  place();
}

function closeMenu(): void {
  const token = menuToken;
  menuHost?.remove();
  menuHost = null;
  menuFrame = null;
  menuToken = null;
  if (token) void send({ kind: "menu-close", token });
}

/** Whether an event happened inside our icon or menu. */
function ours(e: Event): boolean {
  const path = e.composedPath();
  return (iconHost !== null && path.includes(iconHost)) || (menuHost !== null && path.includes(menuHost));
}

document.addEventListener(
  "focusin",
  (e) => {
    if (ours(e)) return;
    const el = e.composedPath()[0] as Element | undefined;
    const found = loginFields(el ?? null);
    if (found && el instanceof HTMLInputElement) {
      if (field !== el) closeMenu();
      field = el;
      fields = found;
      showIcon();
    }
  },
  true,
);

document.addEventListener(
  "focusout",
  () => {
    clearTimeout(hideTimer);
    hideTimer = setTimeout(() => {
      if (!menuHost && document.activeElement !== field) hideIcon();
    }, 150);
  },
  true,
);

document.addEventListener(
  "mousedown",
  (e) => {
    if (menuHost && !ours(e) && e.composedPath()[0] !== field) closeMenu();
  },
  true,
);

document.addEventListener(
  "keydown",
  (e) => {
    if (e.key === "Escape" && menuHost) {
      closeMenu();
      field?.focus();
    }
  },
  true,
);

window.addEventListener("scroll", place, true);
window.addEventListener("resize", place);

api.runtime.onMessage.addListener((msg: ToContent, sender) => {
  if (sender.id !== api.runtime.id) return;
  switch (msg.kind) {
    case "fill": {
      // The frame may have navigated since the menu opened.
      if (location.origin !== msg.origin) return;
      const target = fields && field?.isConnected ? fields : bestLoginFields();
      if (!target) return;
      if (target.username && msg.username) setValue(target.username, msg.username);
      if (target.password && msg.password) setValue(target.password, msg.password);
      closeMenu();
      return;
    }
    case "menu-height":
      if (menuFrame) menuFrame.style.height = `${Math.min(Math.max(msg.height, 40), 360)}px`;
      return;
    case "close-menu":
      menuToken = null;
      closeMenu();
      return;
    case "shortcut":
      if (document.hasFocus() && bestLoginFields()) void send({ kind: "shortcut-fill" });
      return;
  }
});
