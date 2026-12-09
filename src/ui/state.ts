/**
 * Ephemeral in-memory session state store.
 * Zero persistence: never touches localStorage, sessionStorage, IndexedDB,
 * cookies, Service Workers, or URL hash/query parameters.
 */

import { wipeBytes } from "../shared/index.js";

export type ViewId = "create" | "open" | "verify" | "ghostpay" | "help" | "about";
export type ThemeMode = "dark" | "light";

export interface SessionState {
  activeView: ViewId;
  theme: ThemeMode;
  advancedMode: boolean;
  sessionGeneration: number;
  pendingHelpAnchor: string | null;
}

export class AppSession {
  private state: SessionState = {
    activeView: "create",
    theme: "dark",
    advancedMode: false,
    sessionGeneration: 0,
    pendingHelpAnchor: null,
  };

  private readonly objectUrls = new Set<string>();
  private readonly secretBuffers = new Set<Uint8Array>();
  private readonly listeners = new Set<() => void>();
  private readonly clearCallbacks = new Set<() => void>();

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

  private emit(): void {
    for (const listener of this.listeners) listener();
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
    this.objectUrls.add(url);
    return url;
  }

  public revokeTrackedObjectUrl(url: string | null | undefined): void {
    if (!url) return;
    if (this.objectUrls.delete(url)) {
      URL.revokeObjectURL(url);
    }
  }

  /** Track a sensitive Uint8Array for best-effort zeroization on Clear Session. */
  public trackSecretBuffer(buf: Uint8Array): void {
    this.secretBuffers.add(buf);
  }

  public clearSession(): void {
    for (const url of this.objectUrls) {
      URL.revokeObjectURL(url);
    }
    this.objectUrls.clear();

    for (const buf of this.secretBuffers) {
      wipeBytes(buf);
    }
    this.secretBuffers.clear();

    for (const cb of this.clearCallbacks) {
      cb();
    }

    this.state = {
      ...this.state,
      sessionGeneration: this.state.sessionGeneration + 1,
      pendingHelpAnchor: null,
    };
    this.emit();
  }
}
