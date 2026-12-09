import { useEffect, type ReactNode } from 'react'
import { Icon } from './Icon'

/** Right-hand detail panel. Esc or backdrop click closes it. */
export function Drawer({ title, sub, onClose, children, footer }: {
  title: ReactNode
  sub?: ReactNode
  onClose: () => void
  children: ReactNode
  footer?: ReactNode
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])
  return (
    <div className="drawer-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose() }}>
      <aside className="drawer fade-in" role="dialog" aria-modal="true">
        <div className="drawer-head">
          <div style={{ minWidth: 0 }}>
            <div className="card-title">{title}</div>
            {sub && <div className="card-sub">{sub}</div>}
          </div>
          <button className="btn ghost" style={{ padding: '5px 7px' }} onClick={onClose} aria-label="Close"><Icon name="x" size={14}/></button>
        </div>
        <div className="drawer-body">{children}</div>
        {footer && <div className="drawer-foot">{footer}</div>}
      </aside>
    </div>
  )
}

export function Toggle({ on, onChange, label, disabled }: { on: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button type="button" role="switch" aria-checked={on} aria-label={label} disabled={disabled}
      className={`toggle ${on ? 'on' : ''}`} onClick={() => onChange(!on)}>
      <i></i>
    </button>
  )
}

export function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="drawer-section">
      <div className="nav-label" style={{ padding: '0 0 8px' }}>{title}</div>
      {children}
    </div>
  )
}
