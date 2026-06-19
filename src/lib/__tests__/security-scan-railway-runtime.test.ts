import os from 'node:os'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const receiptRow = vi.hoisted(() => ({
  value: { total: 0, signed: null as number | null },
}))

const execSyncMock = vi.hoisted(() => vi.fn(() => ''))

vi.mock('node:child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:child_process')>()
  return {
    ...actual,
    default: { ...actual, execSync: execSyncMock },
    execSync: execSyncMock,
  }
})

vi.mock('@/lib/db', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/db')>()

  return {
    ...actual,
    getDatabase: () => ({
      prepare: (sql: string) => ({
        get: () => {
          if (sql.includes('PRAGMA integrity_check')) return { integrity_check: 'ok' }
          if (sql.includes('mcp_call_log')) return receiptRow.value
          return undefined
        },
      }),
    }),
  }
})

import { runSecurityScan } from '@/lib/security-scan'

const originalEnv = { ...process.env }
const originalGetuid = (process as typeof process & { getuid?: () => number }).getuid

function baseEnv(): NodeJS.ProcessEnv {
  return {
    ...originalEnv,
    API_KEY: 'test-api-key',
    AUTH_PASS: 'strong-password-123',
    MC_ALLOWED_HOSTS: 'localhost,127.0.0.1',
    MC_ENABLE_HSTS: '1',
    MC_COOKIE_SECURE: '1',
    NEXT_PUBLIC_GATEWAY_OPTIONAL: 'true',
    MC_DISABLE_RATE_LIMIT: '',
  }
}

function findCheck(category: keyof ReturnType<typeof runSecurityScan>['categories'], id: string) {
  return runSecurityScan().categories[category].checks.find(check => check.id === id)
}

describe('security scan Railway/runtime handling', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    process.env = baseEnv()
    receiptRow.value = { total: 0, signed: null }
  })

  afterEach(() => {
    vi.restoreAllMocks()
    process.env = originalEnv
    if (originalGetuid) {
      Object.defineProperty(process, 'getuid', { configurable: true, value: originalGetuid })
    } else {
      delete (process as typeof process & { getuid?: () => number }).getuid
    }
  })

  it('treats AUTH_PASS_B64 as a configured admin password', () => {
    delete process.env.AUTH_PASS
    process.env.AUTH_PASS_B64 = Buffer.from('base64-secret-123', 'utf8').toString('base64')

    const check = findCheck('credentials', 'auth_pass')
    expect(check?.status).toBe('pass')
    expect(check?.detail).toContain('strong')
  })

  it('passes MCP receipt signing when there are no recent calls to evaluate', () => {
    receiptRow.value = { total: 0, signed: null }

    const check = findCheck('runtime', 'receipt_signing')
    expect(check?.status).toBe('pass')
    expect(check?.detail).toContain('no unsigned recent records')
  })

  it('warns MCP receipt signing when recent rows include unsigned records', () => {
    receiptRow.value = { total: 3, signed: 2 }

    const check = findCheck('runtime', 'receipt_signing')
    expect(check?.status).toBe('warn')
    expect(check?.detail).toContain('1 unsigned')
  })

  it('marks Railway-managed Linux host controls as non-actionable pass checks', () => {
    vi.spyOn(os, 'platform').mockReturnValue('linux')
    Object.defineProperty(process, 'getuid', { configurable: true, value: () => 1001 })
    process.env.RAILWAY_PROJECT_ID = 'project-id'

    const result = runSecurityScan()
    const osChecks = result.categories.os.checks
    const managedIds = [
      'ntp_sync',
      'firewall',
      'auto_updates',
      'disk_encryption',
      'linux_core_dumps',
      'linux_mac_framework',
      'linux_fail2ban',
      'linux_tmp_noexec',
    ]

    for (const id of managedIds) {
      const check = osChecks.find(item => item.id === id)
      expect(check?.status).toBe('pass')
      expect(check?.detail).toContain('Railway-managed')
      expect(check?.fix).toBe('')
    }

    expect(osChecks.find(item => item.id === 'not_root')?.status).toBe('pass')
    expect(osChecks.find(item => item.id === 'node_supported')?.status).toBe('pass')
    expect(osChecks.find(item => item.id === 'world_writable')).toBeTruthy()
  })
})
