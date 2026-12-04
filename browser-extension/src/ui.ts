// Helpers shared by the extension's pages (menu, popup, pairing).

import { type BridgeState, api } from "./api.ts";
import type { ActionResult, ToBackground } from "./messages.ts";
import type { UnlockOptions } from "./protocol.ts";

/** A localised string from _locales/<lang>/messages.json. */
export function t(key: string, ...subs: string[]): string {
  return api.i18n.getMessage(key, subs) || key;
}

export function send<T>(msg: ToBackground): Promise<T> {
  return api.runtime.sendMessage(msg) as Promise<T>;
}

type Child = Node | string | null | undefined | false;

/** `h("button", { class: "x", onclick }, "text")` */
export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Partial<Record<string, unknown>> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === false) continue;
    if (k.startsWith("on") && typeof v === "function") {
      el.addEventListener(k.slice(2), v as EventListener);
    } else if (k === "class") {
      el.className = String(v);
    } else {
      el.setAttribute(k, v === true ? "" : String(v));
    }
  }
  for (const c of children) if (c) el.append(c);
  return el;
}

/** What a failed state means for the user, and what can be done. */
export function explain(state: Exclude<BridgeState, "ok">, site: string): { text: string; action?: "pair" } {
  switch (state) {
    case "locked":
      return { text: t("stateLocked") };
    case "not_paired":
      return { text: t("stateNotPaired"), action: "pair" };
    case "not_running":
      return { text: t("stateNotRunning") };
    case "disabled":
    case "no_host":
      return { text: t("stateDisabled") };
    case "not_found":
      return { text: site ? t("noLoginsFor", site) : t("noLogins") };
    case "not_allowed":
      return { text: t("notAllowed") };
    case "wrong_password":
      return { text: t("wrongPassword") };
    case "too_many_attempts":
      return { text: t("tooManyAttempts") };
    case "error":
      return { text: t("stateError") };
  }
}

/** Inline SVG icons (24×24, stroked with currentColor). */
const ICONS = {
  lock: '<rect x="5" y="10.5" width="14" height="10" rx="2.5"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15.5" r="1.2" fill="currentColor" stroke="none"/>',
  fingerprint:
    '<path d="M6.5 8.5a6.5 6.5 0 0 1 11 2.2"/><path d="M5 13.5c.4-1 .6-2 .6-3"/><path d="M18.3 14.5c.1 2-.2 3.8-.8 5.3"/><path d="M9 20.5c.7-1.8 1-3.9 1-6a2 2 0 0 1 4 0c0 1-.1 2-.3 3"/><path d="M12.5 20.8c.5-1 .9-2.2 1.1-3.4"/><path d="M6.8 18.6c.8-1.3 1.2-3 1.2-4.6a4 4 0 0 1 8 0"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="3"/>',
  eyeOff:
    '<path d="M9.9 5.7A9.6 9.6 0 0 1 12 5.5C18 5.5 21.5 12 21.5 12a17 17 0 0 1-2.6 3.4"/><path d="M6.6 6.6C4 8.3 2.5 12 2.5 12S6 18.5 12 18.5c1.6 0 3-.4 4.3-1"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/><path d="M3 3l18 18"/>',
  external: '<path d="M14 4.5h5.5V10"/><path d="M19.5 4.5 11 13"/><path d="M18 14v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4"/>',
} as const;

export function icon(name: keyof typeof ICONS, cls = "icon"): SVGSVGElement {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", cls);
  svg.setAttribute("aria-hidden", "true");
  // Static markup from this file, not page data.
  svg.innerHTML = ICONS[name];
  return svg;
}

/**
 * What to show while vykey is locked: a fingerprint button when a finger
 * can open the vault, the master password form in the toolbar popup only
 * (`popup`) when the user allows it, and a link to bring vykey up.
 * `unlocked` runs once a password opened it; a fingerprint is noticed by
 * the caller's polling.
 */
export function lockedView(unlock: UnlockOptions | undefined, popup: boolean, unlocked: () => void): HTMLElement[] {
  const error = h("p", { class: "unlock-error", role: "alert", hidden: true });
  const showError = (state: Exclude<BridgeState, "ok">) => {
    error.textContent = explain(state, "").text;
    error.hidden = false;
  };

  const head = h(
    "div",
    { class: "locked-head" },
    h("span", { class: "lock-badge" }, icon("lock")),
    h(
      "div",
      { class: "locked-text" },
      h("span", { class: "locked-vault" }, unlock?.vault ?? "vykey"),
      h("span", { class: "locked-sub" }, t("vaultLocked")),
    ),
  );
  const body = h("div", { class: "locked-body" });

  if (popup && unlock?.password) {
    const input = h("input", {
      type: "password",
      class: "password",
      placeholder: t("masterPassword"),
      autocomplete: "off",
      spellcheck: "false",
      "aria-label": t("masterPassword"),
    });
    const reveal = h("button", { class: "reveal", type: "button", title: t("showPassword") }, icon("eye"));
    reveal.addEventListener("click", () => {
      const shown = input.type === "text";
      input.type = shown ? "password" : "text";
      reveal.replaceChildren(icon(shown ? "eye" : "eyeOff"));
      input.focus();
    });
    const submit = h("button", { class: "primary", type: "submit" }, t("unlockButton"));
    const form = h("form", { class: "unlock-form" }, h("div", { class: "field" }, input, reveal), submit);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const password = input.value;
      if (!password) {
        input.focus();
        return;
      }
      // Out of the page before the round trip.
      input.value = "";
      input.type = "password";
      input.disabled = submit.disabled = true;
      submit.textContent = t("unlocking");
      error.hidden = true;
      const r = await send<ActionResult>({ kind: "unlock-password", password });
      if (r.state === "ok") {
        unlocked();
        return;
      }
      input.disabled = submit.disabled = false;
      submit.textContent = t("unlockButton");
      showError(r.state);
      form.classList.remove("shake");
      void form.offsetWidth;
      form.classList.add("shake");
      input.focus();
    });
    body.append(form, error);
    setTimeout(() => input.focus(), 0);
  }

  if (unlock?.fingerprint) {
    if (body.childElementCount > 0) body.append(h("div", { class: "or" }, h("span", {}, t("or"))));
    const button = h(
      "button",
      { class: popup && unlock.password ? "secondary wide" : "primary", type: "button" },
      icon("fingerprint"),
      t("unlockFingerprint"),
    );
    button.addEventListener("click", async () => {
      button.disabled = true;
      const r = await send<ActionResult>({ kind: "unlock-fingerprint" });
      if (r.state === "ok") {
        button.replaceWith(
          h("div", { class: "touch" }, icon("fingerprint", "icon pulse"), h("span", {}, t("touchReader"))),
        );
      } else {
        button.disabled = false;
        showError(r.state);
      }
    });
    body.append(button);
    if (!body.contains(error)) body.append(error);
  }

  if (!popup && unlock?.password) body.append(h("p", { class: "hint center" }, t("passwordInPopup")));
  if (!body.contains(error)) body.append(error);

  const open = h("button", { class: "link", type: "button" }, t("openApp"), icon("external", "icon icon-sm"));
  open.addEventListener("click", () => send({ kind: "show-app" }));

  return [h("div", { class: popup ? "locked" : "locked compact" }, head, body, open)];
}

/** Initials avatar for a login title. */
export function avatar(title: string): HTMLElement {
  const letter = [...title.trim()][0]?.toUpperCase() ?? "?";
  return h("span", { class: "avatar", "aria-hidden": "true" }, letter);
}
