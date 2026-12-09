export interface LoopOptions {
  /** Work to run each tick. Errors are reported via onError and never stop the loop. */
  run: () => Promise<void>
  /** Delay until the next run, re-read after every run (so settings changes apply). Non-finite or ≤0 → paused. */
  intervalMs: () => number
  onError?: (err: unknown) => void
}

/** A self-rescheduling, non-overlapping timer loop with on-demand triggering. */
export class Loop {
  private timer: ReturnType<typeof setTimeout> | null = null
  private running = false
  private stopped = true
  private pending = false
  nextAt: number | null = null

  constructor(private readonly opts: LoopOptions) {}

  get busy(): boolean {
    return this.running
  }

  /** Start the loop; runs immediately unless `immediate` is false. */
  start(immediate = true): void {
    if (!this.stopped) return
    this.stopped = false
    if (immediate) void this.tick()
    else this.schedule()
  }

  stop(): void {
    this.stopped = true
    this.clear()
    this.nextAt = null
  }

  /** Run now (or right after the current run finishes), then continue on the interval. */
  trigger(): void {
    if (this.stopped) return
    if (this.running) {
      this.pending = true
      return
    }
    this.clear()
    void this.tick()
  }

  /** Re-read the interval (e.g. after a settings change) without running now. */
  reschedule(): void {
    if (this.stopped || this.running) return
    this.schedule()
  }

  private clear(): void {
    if (this.timer) {
      clearTimeout(this.timer)
      this.timer = null
    }
  }

  private schedule(): void {
    this.clear()
    const ms = this.opts.intervalMs()
    if (!Number.isFinite(ms) || ms <= 0) {
      this.nextAt = null
      return
    }
    this.nextAt = Date.now() + ms
    this.timer = setTimeout(() => void this.tick(), ms)
  }

  private async tick(): Promise<void> {
    if (this.stopped || this.running) return
    this.running = true
    this.nextAt = null
    try {
      await this.opts.run()
    } catch (err) {
      this.opts.onError?.(err)
    } finally {
      this.running = false
      if (!this.stopped) {
        if (this.pending) {
          this.pending = false
          void this.tick()
        } else {
          this.schedule()
        }
      }
    }
  }
}
