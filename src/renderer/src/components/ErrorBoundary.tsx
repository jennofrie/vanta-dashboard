import { Component, type ErrorInfo, type ReactNode } from 'react'

interface State { error: Error | null }

/** Keeps one broken view from blanking the whole window. */
export class ErrorBoundary extends Component<{ children: ReactNode; resetKey?: string }, State> {
  state: State = { error: null }

  static getDerivedStateFromError(error: Error): State {
    return { error }
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('[vanta] view crashed', error, info.componentStack)
  }

  componentDidUpdate(prev: { resetKey?: string }): void {
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null })
  }

  render(): ReactNode {
    if (!this.state.error) return this.props.children
    return (
      <div className="content fade-in">
        <div className="card" style={{ minHeight: 240, display: 'grid', placeItems: 'center', textAlign: 'center' }}>
          <div>
            <div style={{ fontSize: 18, fontWeight: 600 }}>This view hit an unexpected error</div>
            <div className="card-sub" style={{ marginTop: 8 }}>{this.state.error.message}</div>
            <button className="btn" style={{ marginTop: 16 }} onClick={() => this.setState({ error: null })}>Try again</button>
          </div>
        </div>
      </div>
    )
  }
}
