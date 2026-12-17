import { Component, type ErrorInfo, type ReactNode } from "react";

interface ErrorBoundaryProps {
  children: ReactNode;
  title?: string;
  onReset?: () => void;
}

interface ErrorBoundaryState {
  error: Error | null;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  override state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("Syz UI boundary caught error:", error, info.componentStack);
  }

  private handleReset = (): void => {
    this.setState({ error: null });
    this.props.onReset?.();
  };

  override render(): ReactNode {
    if (!this.state.error) return this.props.children;
    return (
      <div
        role="alert"
        className="mx-auto my-8 max-w-lg rounded-xl border border-syz-magenta/50 bg-syz-surface p-6 text-center shadow-sm"
      >
        <h2 className="text-base font-semibold text-syz-text">
          {this.props.title ?? "Something went wrong displaying this view"}
        </h2>
        <p className="mt-2 text-xs text-syz-muted">
          Your encrypted data was not lost. Try resetting this section or reloading the page.
        </p>
        <p className="mt-3 rounded-lg bg-syz-bg px-3 py-2 font-mono text-[11px] text-syz-magentaInk">
          {this.state.error.message || "Unexpected render error"}
        </p>
        <div className="mt-4 flex justify-center gap-2">
          <button
            type="button"
            onClick={this.handleReset}
            className="rounded-lg border border-syz-border bg-syz-surface2 px-3 py-1.5 text-xs font-medium text-syz-text hover:border-syz-cyan/60"
          >
            Try again
          </button>
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="rounded-lg bg-syz-cyan px-3 py-1.5 text-xs font-medium text-white hover:brightness-110 dark:text-slate-950"
          >
            Reload page
          </button>
        </div>
      </div>
    );
  }
}
