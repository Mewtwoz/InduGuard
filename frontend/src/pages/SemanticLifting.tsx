import { useEffect, useState } from 'react'
import { Header } from '../components/layout/Header'
import { MOCK } from '../api/mock'
import { api } from '../api/client'
import type { AnnotatedFunction, BlockAnnotation } from '../types'
import { CheckCircle2, XCircle, MinusCircle, ChevronRight } from 'lucide-react'
import clsx from 'clsx'

const TIER_COLORS = ['text-slate-500', 'text-blue-400', 'text-amber-400', 'text-red-400']
const TIER_BG     = ['bg-slate-800', 'bg-blue-900/30', 'bg-amber-900/30', 'bg-red-900/30']
const TIER_BORDER = ['border-slate-700', 'border-blue-700/40', 'border-amber-700/40', 'border-red-700/40']

const LATTICE_EXCERPT = [
  { id: 'Unknown_Behavior', tier: 0, children: ['Network','Memory','Hardware_PLC','FileSystem','Cryptography'] },
  { id: 'Memory',           tier: 1, children: ['Buffer_Alloc','Buffer_Copy','Pointer_Deref','Integer_Op'] },
  { id: 'Buffer_Copy',      tier: 2, children: ['Overflow_Buffer_Copy','Off_By_One_Copy'] },
  { id: 'Network',          tier: 1, children: ['Socket_Init','Protocol_Parse','Raw_Recv'] },
  { id: 'Protocol_Parse',   tier: 2, children: ['Unbounded_Protocol_Parse','Malformed_Packet_Parse'] },
  { id: 'Hardware_PLC',     tier: 1, children: ['Coil_Write','Register_Read'] },
  { id: 'Coil_Write',       tier: 2, children: ['Unauthenticated_Coil_Write','Safety_Override_Coil_Write'] },
]

function VerdictIcon({ verdict }: { verdict: string }) {
  if (verdict === 'SAT')   return <CheckCircle2 size={13} className="text-green-400" />
  if (verdict === 'UNSAT') return <XCircle size={13} className="text-red-400" />
  return <MinusCircle size={13} className="text-slate-500" />
}

function ConfBar({ value }: { value: number }) {
  return (
    <div className="flex items-center gap-2">
      <div className="w-20 h-1.5 bg-slate-700 rounded-full overflow-hidden">
        <div className="h-full rounded-full transition-all"
          style={{ width: `${value * 100}%`, backgroundColor: value > 0.8 ? '#22c55e' : value > 0.6 ? '#f59e0b' : '#ef4444' }} />
      </div>
      <span className="text-xs text-slate-400 font-mono">{(value * 100).toFixed(0)}%</span>
    </div>
  )
}

export function SemanticLifting() {
  const [tab, setTab] = useState<'annotations' | 'domain' | 'evr'>('annotations')
  const [fn, setFn] = useState<AnnotatedFunction>(MOCK.annotated)

  useEffect(() => {
    api.semantic.annotate(fn.functionName).then(result => {
      if (result?.verifiedBlocks?.length) setFn(result)
    })
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  return (
    <div>
      <Header title="Semantic Lifting" subtitle="Module 2 — Reflexive Prompting: Teacher → Verifier → Student (§3.2)" />
      <div className="p-6 space-y-4">

        {/* Tabs */}
        <div className="flex gap-1 bg-slate-900 rounded-lg p-1 w-fit border border-slate-800">
          {(['annotations','domain','evr'] as const).map(t => (
            <button key={t} onClick={() => setTab(t)}
              className={clsx('px-4 py-1.5 rounded-md text-xs font-medium transition-colors capitalize',
                tab === t ? 'bg-brand-600 text-white' : 'text-slate-400 hover:text-slate-200')}>
              {t === 'evr' ? 'EVR Meter' : t === 'domain' ? 'Domain Lattice' : 'Block Annotations'}
            </button>
          ))}
        </div>

        {tab === 'annotations' && (
          <div className="grid grid-cols-3 gap-4">
            {/* Verified blocks */}
            <div className="col-span-2 card">
              <div className="flex items-center justify-between mb-4">
                <p className="text-sm font-medium text-slate-200">
                  Verified Annotations — <span className="font-mono text-brand-400">{fn.functionName}</span>
                </p>
                <span className="text-xs text-green-400 bg-green-900/30 px-2 py-0.5 rounded-full border border-green-700/30">
                  {fn.verifiedBlocks.length} verified
                </span>
              </div>
              <div className="space-y-2">
                {fn.verifiedBlocks.map((b: BlockAnnotation) => (
                  <div key={b.blockId} className={clsx(
                    'rounded-lg px-4 py-3 border',
                    TIER_BG[b.tier], TIER_BORDER[b.tier],
                  )}>
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2 mb-1">
                          <span className="text-[10px] text-slate-500 font-mono">Block {b.blockId}</span>
                          <span className={clsx('text-[10px] font-semibold uppercase', TIER_COLORS[b.tier])}>Tier {b.tier}</span>
                        </div>
                        <p className={clsx('text-sm font-semibold font-mono', TIER_COLORS[b.tier])}>{b.label}</p>
                        <p className="text-xs text-slate-500 mt-1">{b.rationale}</p>
                      </div>
                      <div className="flex flex-col items-end gap-1.5">
                        <VerdictIcon verdict={b.verdict} />
                        <ConfBar value={b.confidence} />
                      </div>
                    </div>
                  </div>
                ))}
              </div>

              {fn.rejectedBlocks.length > 0 && (
                <div className="mt-4 pt-4 border-t border-slate-800">
                  <p className="text-xs text-red-400 mb-2 flex items-center gap-1">
                    <XCircle size={11} /> {fn.rejectedBlocks.length} block(s) rejected (UNSAT — hallucination)
                  </p>
                  {fn.rejectedBlocks.map((b: BlockAnnotation) => (
                    <div key={b.blockId} className="rounded-lg px-4 py-2 border border-red-800/40 bg-red-950/20 opacity-60">
                      <span className="text-xs font-mono text-red-400">Block {b.blockId}: {b.label}</span>
                      <p className="text-[10px] text-slate-600">{b.rationale}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Reflexive prompting stats */}
            <div className="space-y-3">
              <div className="card">
                <p className="section-title">Reflexive Prompting</p>
                <div className="space-y-3 text-sm">
                  {[
                    ['Teacher', 'DeepSeek-v3', 'text-blue-400'],
                    ['Verifier', 'Joern CPG Oracle', 'text-green-400'],
                    ['Student', 'Qwen3-7B (QLoRA)', 'text-amber-400'],
                  ].map(([role, model, color]) => (
                    <div key={role} className="flex justify-between">
                      <span className="text-slate-500">{role}</span>
                      <span className={`text-xs font-medium ${color}`}>{model}</span>
                    </div>
                  ))}
                  <div className="border-t border-slate-800 pt-3">
                    <div className="flex justify-between">
                      <span className="text-slate-500">Rejection rate</span>
                      <span className="text-xs text-red-400 font-mono">
                        {((fn.rejectedBlocks.length / (fn.verifiedBlocks.length + fn.rejectedBlocks.length)) * 100).toFixed(1)}%
                      </span>
                    </div>
                  </div>
                </div>
              </div>
              <div className="card">
                <p className="section-title">Tier Distribution</p>
                {[1,2,3].map(tier => {
                  const count = fn.verifiedBlocks.filter((b: BlockAnnotation) => b.tier === tier).length
                  return (
                    <div key={tier} className="flex items-center gap-2 mb-2">
                      <span className={clsx('text-xs w-10', TIER_COLORS[tier])}>Tier {tier}</span>
                      <div className="flex-1 h-1.5 bg-slate-700 rounded-full overflow-hidden">
                        <div className="h-full rounded-full"
                          style={{
                            width: `${(count / fn.verifiedBlocks.length) * 100}%`,
                            backgroundColor: ['','#60a5fa','#fbbf24','#f87171'][tier],
                          }} />
                      </div>
                      <span className="text-xs text-slate-500">{count}</span>
                    </div>
                  )
                })}
              </div>
            </div>
          </div>
        )}

        {tab === 'domain' && (
          <div className="card">
            <p className="text-sm font-medium text-slate-200 mb-1">ICS Abstract Domain  <span className="text-brand-400">A</span> — 3-tier lattice</p>
            <p className="text-xs text-slate-500 mb-5">5 Tier-1 macro categories · 27 Tier-2 actions · 43 Tier-3 risk labels</p>
            <div className="overflow-x-auto">
              <div className="flex gap-6 min-w-max">
                {['Network','Memory','Hardware_PLC','FileSystem','Cryptography'].map(tier1 => (
                  <div key={tier1} className="flex flex-col items-center gap-2 min-w-[160px]">
                    <div className="bg-brand-900/40 border border-brand-700/50 rounded-lg px-4 py-2 text-center w-full">
                      <p className="text-xs font-semibold text-brand-300">{tier1.replace('_', ' ')}</p>
                      <p className="text-[10px] text-slate-500">Tier 1</p>
                    </div>
                    <ChevronRight size={10} className="text-slate-600 rotate-90" />
                    {LATTICE_EXCERPT.filter(n => n.tier === 2 && LATTICE_EXCERPT.find(p => p.id === tier1)?.children.includes(n.id.split('_')[0] + (tier1 === 'Network' ? '' : '_' + n.id.split('_')[1]))).slice(0,2).map(n => (
                      <div key={n.id}>
                        <div className="bg-amber-900/20 border border-amber-700/30 rounded-lg px-3 py-1.5 w-full text-center mb-1">
                          <p className="text-[10px] text-amber-300 font-medium">{n.id}</p>
                          <p className="text-[9px] text-slate-500">Tier 2</p>
                        </div>
                        {n.children.map(c => (
                          <div key={c} className="bg-red-950/30 border border-red-800/30 rounded px-2 py-1 mb-0.5">
                            <p className="text-[9px] text-red-300 font-mono">{c}</p>
                          </div>
                        ))}
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {tab === 'evr' && (
          <div className="grid grid-cols-2 gap-4">
            <div className="card">
              <p className="section-title">Empirical Violation Rate (EVR)</p>
              <div className="flex items-end gap-6 mt-4">
                <div>
                  <p className="text-5xl font-bold text-green-400">5.8%</p>
                  <p className="text-xs text-slate-500 mt-1">EVR on 500-function golden set</p>
                </div>
                <div>
                  <p className="text-3xl font-bold text-brand-400">94.2%</p>
                  <p className="text-xs text-slate-500 mt-1">Semantic alignment rate</p>
                </div>
              </div>
              <div className="mt-6 h-2 bg-slate-700 rounded-full overflow-hidden">
                <div className="h-full bg-green-500 rounded-full" style={{ width: '94.2%' }} />
              </div>
              <div className="flex justify-between mt-1">
                <span className="text-[10px] text-green-400">Aligned</span>
                <span className="text-[10px] text-red-400">Violations 5.8%</span>
              </div>
            </div>
            <div className="card">
              <p className="section-title">Violation Analysis</p>
              <p className="text-xs text-slate-400 mb-4">Failures concentrated in obfuscated proprietary crypto loops where decompiled output lacks semantic cues.</p>
              <div className="space-y-2">
                {[
                  { label: 'Obfuscated crypto loops', pct: 62 },
                  { label: 'Proprietary ISA instructions', pct: 21 },
                  { label: 'Inlined compiler intrinsics', pct: 11 },
                  { label: 'Other', pct: 6 },
                ].map(({ label, pct }) => (
                  <div key={label} className="flex items-center gap-3">
                    <span className="text-xs text-slate-400 w-48">{label}</span>
                    <div className="flex-1 h-1.5 bg-slate-700 rounded-full overflow-hidden">
                      <div className="h-full bg-red-500 rounded-full" style={{ width: `${pct}%` }} />
                    </div>
                    <span className="text-xs text-slate-500 w-8 text-right">{pct}%</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

      </div>
    </div>
  )
}
