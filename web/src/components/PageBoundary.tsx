import { Component, type ReactNode } from "react";

/** Keeps a render failure inside the page body: the shell, sidebar and other pages stay usable. Reset by remounting (key). */
export class PageBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="card" role="alert">
        <b>Page failed to load</b>
        <div className="muted small">{this.state.error.message}</div>
        <button type="button" className="btn btn--sm" onClick={() => window.location.reload()}>Reload</button>
      </div>
    );
  }
}
