/**
 * API client — talks to the SCAA FastAPI backend on localhost:8000.
 * All methods fall back to rich mock data when the server is unreachable,
 * so the UI is fully interactive in demo / offline mode.
 *
 * Payload conventions (mirror scaa/server.py):
 *   - All keys are camelCase (server accepts both via pydantic aliases).
 *   - Function-scoped endpoints accept an optional `binaryPath` — if omitted,
 *     the server falls back to the last binary seen via pipeline.run / cpg.extract.
 *     We also cache it client-side so callers don't have to pass it every time.
 */

import type {
  CPGraph, AnnotatedFunction, SSCKGraph,
  GraphormerOutput, APTAlert, APTFingerprint,
  PipelineResult, CVETestCase,
} from '../types'
import { MOCK } from './mock'

const BASE = '/api'

// ── Session state ────────────────────────────────────────────────────────────
// Remember the most-recent binary so function-scoped pages don't need to
// re-enter the path every time. Matches the server-side cache behaviour.
let _currentBinary: string | null = null

export const session = {
  setBinary(path: string) { _currentBinary = path },
  getBinary(): string | null { return _currentBinary },
  clear() { _currentBinary = null },
}

function withBinary<T extends object>(body: T, binaryPath?: string): T & { binaryPath?: string } {
  const bp = binaryPath ?? _currentBinary ?? undefined
  return bp ? { ...body, binaryPath: bp } : body
}

// ── HTTP helpers ─────────────────────────────────────────────────────────────

async function get<T>(path: string, fallback: T, query?: Record<string, string>): Promise<T> {
  try {
    const url = query
      ? `${BASE}${path}?${new URLSearchParams(query).toString()}`
      : `${BASE}${path}`
    const r = await fetch(url)
    if (!r.ok) throw new Error(r.statusText)
    return r.json()
  } catch {
    return fallback
  }
}

async function post<T>(path: string, body: unknown, fallback: T): Promise<T> {
  try {
    const r = await fetch(`${BASE}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    })
    if (!r.ok) throw new Error(r.statusText)
    return r.json()
  } catch {
    // Simulate processing delay in demo mode
    await new Promise(res => setTimeout(res, 600 + Math.random() * 800))
    return fallback
  }
}

// ── API surface ──────────────────────────────────────────────────────────────

export const api = {
  health: () => get<{ status: string; version: string; modules: Record<string, boolean> }>(
    '/health',
    { status: 'offline', version: 'mock', modules: {} },
  ),

  pipeline: {
    run: (binaryPath: string) => {
      session.setBinary(binaryPath)
      return post<PipelineResult>('/pipeline/run', { binaryPath }, MOCK.pipelineResult)
    },
  },

  cpg: {
    extract: (binaryPath: string, functionName?: string) => {
      session.setBinary(binaryPath)
      return post<CPGraph>('/cpg/extract', { binaryPath, functionName }, MOCK.cpg)
    },
    list: (binaryPath?: string) => {
      const bp = binaryPath ?? _currentBinary
      if (bp) session.setBinary(bp)
      return get<string[]>('/cpg/functions', MOCK.functionList,
        bp ? { binaryPath: bp } : undefined)
    },
  },

  semantic: {
    annotate: (functionName: string, binaryPath?: string) =>
      post<AnnotatedFunction>('/semantic/annotate',
        withBinary({ functionName }, binaryPath), MOCK.annotated),
    domain: () => get('/semantic/domain', MOCK.domainStats),
  },

  ssckg: {
    transform: (functionName: string, binaryPath?: string) =>
      post<SSCKGraph>('/ssckg/transform',
        withBinary({ functionName }, binaryPath), MOCK.ssckg),
  },

  graphormer: {
    infer: (functionName: string, binaryPath?: string) =>
      post<GraphormerOutput>('/graphormer/infer',
        withBinary({ functionName }, binaryPath), MOCK.graphormerOutput),
  },

  apt: {
    fingerprints: () => get<APTFingerprint[]>('/apt/fingerprints', MOCK.fingerprints),
    detect: (functionName: string, binaryPath?: string) =>
      post<APTAlert[]>('/apt/detect',
        withBinary({ functionName }, binaryPath), MOCK.aptAlerts),
  },

  testbed: {
    runSuite: () => post<CVETestCase[]>('/testbed/run', {}, MOCK.cveTestCases),
    status: () => get<{ online: boolean; nodes: unknown[]; links?: unknown[] }>(
      '/testbed/status', { online: true, nodes: [], links: [] }),
  },
}
