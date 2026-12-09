import type { Device, Finding, ThreatsState } from '@shared/types'

const PENALTY = { Critical: 15, High: 8, Medium: 3, Low: 1 } as const
const CAP = { Critical: 45, High: 24, Medium: 12, Low: 5 } as const

/**
 * Composite network security health (0–100, higher is better). Pure.
 * Open findings by severity (capped per band) + live Critical/High alerts + untrusted online devices.
 */
export function computeHealthScore(findings: Pick<Finding, 'severity'>[], threats: Pick<ThreatsState, 'activeCount'>, devices: Pick<Device, 'trusted' | 'online' | 'isSelf'>[] = []): number {
  let penalty = 0
  for (const band of ['Critical', 'High', 'Medium', 'Low'] as const) {
    const n = findings.filter((f) => f.severity === band).length
    penalty += Math.min(n * PENALTY[band], CAP[band])
  }
  penalty += Math.min(threats.activeCount * 10, 20)
  penalty += Math.min(devices.filter((d) => d.online && !d.trusted && !d.isSelf).length * 2, 10)
  return Math.max(0, Math.min(100, Math.round(100 - penalty)))
}
