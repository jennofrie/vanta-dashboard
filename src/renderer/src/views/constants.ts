import type { Severity } from '@shared/types'

export const SEV_DOT: Record<Severity, string> = {
  Critical: 'red',
  High: 'red',
  Medium: 'amber',
  Low: ''
}

export const SEV_CLASS: Record<string, string> = {
  Critical: 'crit',
  High: 'high',
  Medium: 'med',
  Low: 'low'
}

export const SEV_COLOR: Record<Severity, string> = {
  Critical: 'var(--red)',
  High: 'oklch(0.78 0.20 35)',
  Medium: 'var(--amber)',
  Low: 'var(--lime)'
}

export const SEVERITY_FILTERS = ['All', 'Critical', 'High', 'Medium', 'Low'] as const
export type SeverityFilter = (typeof SEVERITY_FILTERS)[number]

export const PROFILE_LABEL: Record<string, string> = { quick: 'Quick', standard: 'Standard', extended: 'Extended' }
