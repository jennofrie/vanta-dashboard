import { join } from 'node:path'
import { app, BrowserWindow, Menu, nativeImage, session, shell, Tray } from 'electron'
import type { Settings } from '@shared/types'
import { startRuntime } from './agent/ipc'
import { createFileLogger } from './logger'
import { isAllowedExternalUrl, isDevServerUrl } from './agent/security'

const devUrl = process.env.ELECTRON_RENDERER_URL

// Dev/E2E only: isolate the database, logs and single-instance lock. Packaged builds ignore it.
if (!app.isPackaged && process.env.VANTA_USER_DATA) app.setPath('userData', process.env.VANTA_USER_DATA)

// One agent per machine: a second instance would double-sweep and fight over the database.
if (!app.requestSingleInstanceLock()) {
  app.quit()
} else {
  let mainWindow: BrowserWindow | null = null
  let runtime: ReturnType<typeof startRuntime> | null = null
  let tray: Tray | null = null
  let quitting = false
  const background = () => runtime?.agent.getSettings().background.runInBackground === true
  const log = createFileLogger(join(app.getPath('userData'), 'logs'), !app.isPackaged)

  process.on('uncaughtException', (e) => log.error('uncaughtException', e))
  process.on('unhandledRejection', (e) => log.error('unhandledRejection', e))

  const createWindow = (): BrowserWindow => {
    const win = new BrowserWindow({
      width: 1440,
      height: 900,
      minWidth: 1024,
      minHeight: 700,
      show: false,
      title: 'VANTA',
      backgroundColor: '#0c1320',
      autoHideMenuBar: true,
      // Linux has no bundle icon; macOS/Windows take it from the packaged app.
      ...(process.platform === 'linux'
        ? { icon: app.isPackaged ? join(process.resourcesPath, 'icon.png') : join(__dirname, '../../build/icon.png') }
        : {}),
      webPreferences: {
        preload: join(__dirname, '../preload/index.cjs'),
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
        webSecurity: true,
        spellcheck: false
      }
    })
    win.on('ready-to-show', () => win.show())
    // Background mode: closing the window keeps monitoring running in the tray.
    win.on('close', (e) => {
      if (!quitting && background()) {
        e.preventDefault()
        win.hide()
      }
    })
    win.on('closed', () => {
      if (mainWindow === win) mainWindow = null
    })

    // Never navigate away from the bundled UI; open nothing in-app.
    win.webContents.on('will-navigate', (e, url) => {
      if (isDevServerUrl(url, devUrl)) return
      e.preventDefault()
    })
    win.webContents.on('will-redirect', (e) => e.preventDefault())
    win.webContents.setWindowOpenHandler(({ url }) => {
      // Only known documentation links (NVD, vendor advisories) may open — in the system browser.
      if (isAllowedExternalUrl(url)) void shell.openExternal(url)
      else log.warn('blocked window.open', url)
      return { action: 'deny' }
    })
    win.webContents.on('render-process-gone', (_e, d) => log.error('renderer gone', d))

    if (devUrl) void win.loadURL(devUrl)
    else void win.loadFile(join(__dirname, '../renderer/index.html'))
    return win
  }

  const showMain = (view?: string) => {
    if (!mainWindow || mainWindow.isDestroyed()) mainWindow = createWindow()
    if (mainWindow.isMinimized()) mainWindow.restore()
    mainWindow.show()
    mainWindow.focus()
    if (view) mainWindow.webContents.send('vanta:navigate', view)
  }

  app.on('second-instance', () => showMain())

  const iconPath = () => (app.isPackaged ? join(process.resourcesPath, 'icon.png') : join(__dirname, '../../build/icon.png'))

  /** Tray, menu and login item follow the background settings. */
  const applyBackground = (s: Settings) => {
    if (process.platform === 'darwin' || process.platform === 'win32') {
      try {
        app.setLoginItemSettings({ openAtLogin: s.background.launchAtLogin })
      } catch (e) {
        log.warn('could not update the login item', e)
      }
    }
    if (s.background.runInBackground && !tray) {
      const img = nativeImage.createFromPath(iconPath())
      tray = new Tray(img.isEmpty() ? img : img.resize({ width: 18, height: 18 }))
      tray.setToolTip('VANTA — monitoring your network')
      tray.setContextMenu(Menu.buildFromTemplate([
        { label: 'Open VANTA', click: () => showMain() },
        { label: 'Rescan network', click: () => runtime?.agent.rescan() },
        { label: 'Audit router exposure', click: () => void runtime?.agent.auditEdge() },
        { type: 'separator' },
        { label: 'Quit VANTA', click: () => { quitting = true; app.quit() } }
      ]))
      tray.on('click', () => showMain())
    } else if (!s.background.runInBackground && tray) {
      tray.destroy()
      tray = null
    }
  }

  app.on('web-contents-created', (_e, contents) => {
    contents.on('will-attach-webview', (e) => e.preventDefault())
  })

  void app.whenReady().then(() => {
    // The UI needs no device permissions (camera, mic, geolocation, notifications are main-process only).
    session.defaultSession.setPermissionRequestHandler((_wc, _perm, cb) => cb(false))
    session.defaultSession.setPermissionCheckHandler(() => false)

    runtime = startRuntime({ log, devUrl, navigate: (view) => showMain(view), onSettings: applyBackground })
    applyBackground(runtime.agent.getSettings())
    mainWindow = createWindow()
    log.info(`VANTA ${app.getVersion()} started (${process.platform}/${process.arch})`)

    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) mainWindow = createWindow()
    })
  })

  app.on('before-quit', () => {
    quitting = true
    tray?.destroy()
    tray = null
    runtime?.stop()
    runtime = null
  })

  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin' && !background()) app.quit()
  })
}
