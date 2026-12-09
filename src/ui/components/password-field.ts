/**
 * Accessible password entry field hardened with secretInputAttrs,
 * Show/Hide toggle, live local <meter> strength estimator, and
 * offline CSPRNG passphrase generator.
 */

import {
  estimatePasswordStrength,
  generatePassphrase,
  type PasswordStrengthEstimate,
} from "../../crypto/index.js";
import { el, helpButton, secretInputAttrs } from "../dom.js";

export interface PasswordFieldOptions {
  readonly id: string;
  readonly label: string;
  readonly placeholder?: string;
  readonly showStrength?: boolean;
  readonly showGenerator?: boolean;
  readonly helpAnchor?: string;
  readonly onHelp?: (anchor: string) => void;
  readonly onChange?: (value: string, strength: PasswordStrengthEstimate) => void;
}

export interface PasswordFieldHandle {
  readonly element: HTMLElement;
  readonly input: HTMLInputElement;
  getValue(): string;
  setValue(value: string): void;
  getStrength(): PasswordStrengthEstimate;
  clear(): void;
}

export function createPasswordField(options: PasswordFieldOptions): PasswordFieldHandle {
  const statusId = `${options.id}-strength`;

  const input = el(
    "input",
    secretInputAttrs({
      id: options.id,
      type: "password",
      class: "input",
      placeholder: options.placeholder ?? "Enter passphrase...",
      "aria-describedby": options.showStrength ? statusId : undefined,
    }),
  );

  const toggleBtn = el(
    "button",
    {
      type: "button",
      class: "btn",
      "aria-pressed": "false",
      "aria-controls": options.id,
    },
    "Show",
  );

  const setRevealed = (revealed: boolean): void => {
    input.type = revealed ? "text" : "password";
    toggleBtn.setAttribute("aria-pressed", revealed ? "true" : "false");
    toggleBtn.textContent = revealed ? "Hide" : "Show";
  };

  toggleBtn.addEventListener("click", () => {
    setRevealed(input.type === "password");
  });

  const labelRow = el("div", { class: "row" }, el("label", { for: options.id }, options.label));
  if (options.onHelp) {
    labelRow.appendChild(
      helpButton(
        options.helpAnchor ?? "help-passwords",
        "Password security & Argon2id presets",
        options.onHelp,
      ),
    );
  }

  let meterEl: HTMLMeterElement | null = null;
  let strengthText: HTMLDivElement | null = null;

  if (options.showStrength) {
    meterEl = el("meter", {
      class: "ge-meter",
      min: "0",
      max: "4",
      low: "2",
      high: "3",
      optimum: "4",
      value: "0",
      "aria-label": "Estimated password strength",
    });
    strengthText = el("div", {
      id: statusId,
      class: "small muted",
      role: "status",
      "aria-live": "polite",
    });
  }

  let currentStrength = estimatePasswordStrength("");

  const syncStrength = (emitChange: boolean): void => {
    currentStrength = estimatePasswordStrength(input.value);
    if (meterEl && strengthText) {
      meterEl.value = currentStrength.score;
      if (input.value.length === 0) {
        strengthText.textContent = currentStrength.guidance;
      } else {
        strengthText.textContent =
          `Strength: ${currentStrength.label} (~${currentStrength.entropyBits.toFixed(1)} bits, ` +
          `${currentStrength.codePointCount} chars) — ${currentStrength.guidance}`;
      }
    }
    if (emitChange && options.onChange) {
      options.onChange(input.value, currentStrength);
    }
  };

  syncStrength(false);

  input.addEventListener("input", () => {
    syncStrength(true);
  });

  const controlsRow = el("div", { class: "row" }, toggleBtn);

  if (options.showGenerator) {
    const genBtn = el(
      "button",
      { type: "button", class: "btn" },
      "Generate Strong Passphrase",
    );
    genBtn.addEventListener("click", () => {
      input.value = generatePassphrase(8);
      setRevealed(true);
      syncStrength(true);
      input.focus();
    });
    controlsRow.appendChild(genBtn);
  }

  const wrapper = el(
    "div",
    { class: "field" },
    labelRow,
    input,
    controlsRow,
    meterEl,
    strengthText,
  );

  return {
    element: wrapper,
    input,
    getValue(): string {
      return input.value;
    },
    setValue(value: string): void {
      input.value = value;
      syncStrength(true);
    },
    getStrength(): PasswordStrengthEstimate {
      return currentStrength;
    },
    clear(): void {
      input.value = "";
      setRevealed(false);
      syncStrength(false);
    },
  };
}
