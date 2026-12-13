import React from "react";
import { AlertTriangle } from "lucide-react";

export class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }

  componentDidCatch(error, errorInfo) {
    console.error("ErrorBoundary caught an unhandled error:", error, errorInfo);
  }

  handleReload = () => {
    this.setState({ hasError: false, error: null });
    window.location.reload();
  };

  render() {
    if (this.state.hasError) {
      return (
        <div className="flex h-screen w-screen items-center justify-center bg-bg text-text p-6">
          <div className="max-w-md w-full bg-surface border border-border rounded-lg p-6 space-y-4 text-center">
            <AlertTriangle className="w-6 h-6 text-critical mx-auto" aria-hidden="true" />
            <div>
              <h2 className="text-base font-medium text-text">Interface error</h2>
              <p className="text-xs text-muted mt-1">
                The console encountered an unexpected issue while rendering this view.
              </p>
            </div>
            {this.state.error && (
              <div className="bg-raised p-3 rounded border border-border text-[11px] font-mono text-critical text-left overflow-x-auto max-h-32">
                {this.state.error.message || String(this.state.error)}
              </div>
            )}
            <div className="pt-2 flex justify-center gap-3">
              <button
                type="button"
                onClick={this.handleReload}
                className="flex items-center gap-2 h-8 px-4 bg-accent hover:bg-accent/90 text-bg text-xs font-medium rounded transition-colors"
              >
                Reload application
              </button>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
