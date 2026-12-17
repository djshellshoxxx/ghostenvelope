/**
 * Ephemeral in-memory session state store.
 * Zero persistence: never touches localStorage, sessionStorage, IndexedDB,
 * cookies, Service Workers, or URL hash/query parameters.
 */

import type { QualifiedCarrierFormat } from "../carriers/index.js";
import type { OpenedPolicySummary } from "../policy/index.js";
import { createLocalPolicyManager, type LocalPolicyManager } from "../policy-store/index.js";
import { wipeBytes, type AeadSuite, type PayloadKind } from "../shared/index.js";
import { dismissAllConfirmDialogs } from "./components/index.js";

export type ViewId = "create" | "open" | "verify" | "ghostpay" | "help" | "about";
export type ThemeMode = "dark" | "light";

export interface GhostPayHandoffPayload {
  readonly payloadBytes: Uint8Array;
  readonly kind: PayloadKind;
  readonly filename: string;
  readonly aead: AeadSuite;
  readonly padded: boolean;
  readonly envelopeVersion?: 1 | 2;
  readonly policy?: OpenedPolicySummary;
  readonly extractedFromCarrier?: {
    readonly format: QualifiedCarrierFormat;
    readonly bitsPerUnit: 1 | 2;
    readonly placementMode: "standard" | "keyed";
  };
}

export interface SessionState {
  activeView: ViewId;
  theme: ThemeMode;
  advancedMode: boolean;
  sessionGeneration: number;
  pendingHelpAnchor: string | null;
  pendingVerifyAnchor: string | null;
}

export class AppSession {
  public readonly policyManager: LocalPolicyManager;

  // Dark theme is the intentional default for consistent contrast and zero-persistence / Tor parity.
  private state: SessionState = {
    activeView: "create",
    theme: "dark",
    advancedMode: false,
    sessionGeneration: 0,
    pendingHelpAnchor: null,
    pendingVerifyAnchor: null,
  };

  private pendingGhostPayHandoff: GhostPayHandoffPayload | null = null;

  private readonly objectUrls = new Set<string>();
  private readonly downloadTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly secretBuffers = new Set<Uint8Array>();
  private readonly listeners = new Set<() => void>();
  private readonly clearCallbacks = new Set<() => void>();
  private readonly viewUnsubscribers = new Set<() => void>();
  private readonly disposeWindowListeners: (() => void) | null = null;

  constructor(policyManager?: LocalPolicyManager) {
    this.policyManager = policyManager ?? createLocalPolicyManager();
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      const wipeVolatile = (): void => {
        this.policyManager.clearVolatileSession();
        if (this.pendingGhostPayHandoff) {
          wipeBytes(this.pendingGhostPayHandoff.payloadBytes);
          this.pendingGhostPayHandoff = null;
        }
        for (const buf of this.secretBuffers) {
          wipeBytes(buf);
        }
      };
      const onPageHide = (): void => {
        this.clearSession();
      };
      const onPageShow = (ev: PageTransitionEvent): void => {
        if (ev.persisted) {
          this.clearSession();
        }
      };
      window.addEventListener("pagehide", onPageHide);
      window.addEventListener("pageshow", onPageShow);
      window.addEventListener("beforeunload", wipeVolatile);
      this.disposeWindowListeners = (): void => {
        window.removeEventListener("pagehide", onPageHide);
        window.removeEventListener("pageshow", onPageShow);
        window.removeEventListener("beforeunload", wipeVolatile);
      };
    }
  }

  public dispose(): void {
    this.clearSession();
    if (this.disposeWindowListeners) {
      this.disposeWindowListeners();
    }
    this.listeners.clear();
    this.clearCallbacks.clear();
  }

  public getState(): Readonly<SessionState> {
    return this.state;
  }

  public subscribe(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  public onClear(cb: () => void): () => void {
    this.clearCallbacks.add(cb);
    return () => this.clearCallbacks.delete(cb);
  }

  /**
   * Register a view-scoped subscription or cleanup callback that will be
   * automatically unsubscribed whenever views are torn down on Clear Session.
   */
  public trackViewUnsubscribe(unsub: () => void): void {
    this.viewUnsubscribers.add(unsub);
  }

  /** Dispose all view-scoped subscriptions before tearing down mounted view DOM. */
  public disposeViews(): void {
    for (const unsub of this.viewUnsubscribers) {
      unsub();
    }
    this.viewUnsubscribers.clear();
  }

  private emit(): void {
    for (const listener of [...this.listeners]) listener();
  }

  public setView(view: ViewId): void {
    this.state = { ...this.state, activeView: view };
    this.emit();
  }

  public navigateToHelp(anchorId: string): void {
    this.state = { ...this.state, activeView: "help", pendingHelpAnchor: anchorId };
    this.emit();
  }

  public consumeHelpAnchor(): string | null {
    const anchor = this.state.pendingHelpAnchor;
    if (anchor !== null) {
      this.state = { ...this.state, pendingHelpAnchor: null };
    }
    return anchor;
  }

  /** Navigate directly to Verify -> Local Policy Manager without mutating location.hash. */
  public navigateToPolicyManager(): void {
    this.state = {
      ...this.state,
      activeView: "verify",
      pendingVerifyAnchor: "verify-policy-manager-card",
    };
    this.emit();
  }

  public consumeVerifyAnchor(): string | null {
    const anchor = this.state.pendingVerifyAnchor;
    if (anchor !== null) {
      this.state = { ...this.state, pendingVerifyAnchor: null };
    }
    return anchor;
  }

  /**
   * Ephemerally hand off an already-decrypted GhostPay payload from Open -> GhostPay -> Open
   * in volatile RAM so single-use envelopes never require a second extraction.
   * Wiped automatically on consume, Clear Session, or pagehide/beforeunload.
   */
  public handoffToGhostPay(handoff: GhostPayHandoffPayload): void {
    if (this.pendingGhostPayHandoff) {
      this.releaseSecretBuffer(this.pendingGhostPayHandoff.payloadBytes);
      this.pendingGhostPayHandoff = null;
    }
    const copy = new Uint8Array(handoff.payloadBytes.byteLength);
    copy.set(handoff.payloadBytes);
    this.trackSecretBuffer(copy);
    this.pendingGhostPayHandoff = {
      ...handoff,
      payloadBytes: copy,
    };
    this.state = { ...this.state, activeView: "ghostpay" };
    this.emit();
  }

  public consumeGhostPayHandoff(): GhostPayHandoffPayload | null {
    const item = this.pendingGhostPayHandoff;
    this.pendingGhostPayHandoff = null;
    return item;
  }

  public toggleTheme(): void {
    const next: ThemeMode = this.state.theme === "dark" ? "light" : "dark";
    this.state = { ...this.state, theme: next };
    if (next === "light") document.documentElement.setAttribute("data-theme", "light");
    else document.documentElement.removeAttribute("data-theme");
    this.emit();
  }

  public toggleAdvancedMode(): void {
    this.state = { ...this.state, advancedMode: !this.state.advancedMode };
    this.emit();
  }

  /** Track an object URL so it is guaranteed revoked on Clear Session or release. */
  public createTrackedObjectUrl(bytes: Uint8Array, mimeType: string): string {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const url = URL.createObjectURL(new Blob([copy], { type: mimeType }));
    wipeBytes(copy);
    this.objectUrls.add(url);
    return url;
  }

  /** Track a short-lived local download Blob URL so Clear Session revokes it immediately. */
  public trackDownloadUrl(url: string, delayMs = 60_000): void {
    this.objectUrls.add(url);
    const timer = setTimeout(() => {
      this.downloadTimers.delete(url);
      this.revokeTrackedObjectUrl(url);
    }, delayMs);
    this.downloadTimers.set(url, timer);
  }

  public revokeTrackedObjectUrl(url: string | null | undefined): void {
    if (!url) return;
    const timer = this.downloadTimers.get(url);
    if (timer !== undefined) {
      clearTimeout(timer);
      this.downloadTimers.delete(url);
    }
    if (this.objectUrls.delete(url)) {
      URL.revokeObjectURL(url);
    }
  }

  /** Track a sensitive Uint8Array for best-effort zeroization on Clear Session. */
  public trackSecretBuffer(buf: Uint8Array): void {
    this.secretBuffers.add(buf);
  }

  /** Best-effort zero a sensitive Uint8Array and remove its strong reference from the session. */
  public releaseSecretBuffer(buf: Uint8Array | null | undefined): void {
    if (!buf) return;
    this.secretBuffers.delete(buf);
    wipeBytes(buf);
  }

  /**
   * Wipe volatile in-memory session inputs, keys, previews, and session-only
   * policy keys. Intentionally preserves persistent revocation tombstones and
   * persistent device-bound keys (use explicit Policy Manager wipe for those).
   */
  public clearSession(): void {
    dismissAllConfirmDialogs();

    if (this.pendingGhostPayHandoff) {
      this.releaseSecretBuffer(this.pendingGhostPayHandoff.payloadBytes);
      this.pendingGhostPayHandoff = null;
    }

    for (const timer of this.downloadTimers.values()) {
      clearTimeout(timer);
    }
    this.downloadTimers.clear();

    for (const url of this.objectUrls) {
      URL.revokeObjectURL(url);
    }
    this.objectUrls.clear();

    for (const buf of this.secretBuffers) {
      wipeBytes(buf);
    }
    this.secretBuffers.clear();

    this.policyManager.clearVolatileSession();

    for (const cb of [...this.clearCallbacks]) {
      cb();
    }

    this.disposeViews();

    this.state = {
      ...this.state,
      sessionGeneration: this.state.sessionGeneration + 1,
      pendingHelpAnchor: null,
      pendingVerifyAnchor: null,
    };
    this.emit();
  }
}
