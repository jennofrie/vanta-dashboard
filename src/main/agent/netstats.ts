import type { NetStats } from '@shared/types'

/** Keeps the latest RX/TX Mbps plus a bounded rolling history for sparklines. */
export class NetStatsAccumulator {
  private rx: number[] = []
  private tx: number[] = []
  constructor(private readonly max = 12) {}

  push(rxMbps: number, txMbps: number): void {
    const clean = (v: number) => (Number.isFinite(v) && v >= 0 ? v : 0)
    this.rx.push(clean(rxMbps))
    this.tx.push(clean(txMbps))
    if (this.rx.length > this.max) this.rx.shift()
    if (this.tx.length > this.max) this.tx.shift()
  }

  snapshot(deviceHistory: number[] = [], eventHistory: number[] = []): NetStats {
    return {
      rxMbps: this.rx.at(-1) ?? 0,
      txMbps: this.tx.at(-1) ?? 0,
      rxHistory: [...this.rx],
      txHistory: [...this.tx],
      deviceHistory,
      eventHistory
    }
  }
}

/** bytes/sec → Mbps with one decimal. */
export function toMbps(bytesPerSec: number | null | undefined): number {
  const v = typeof bytesPerSec === 'number' && Number.isFinite(bytesPerSec) ? bytesPerSec : 0
  return Math.max(0, Math.round(((v * 8) / 1e6) * 10) / 10)
}
