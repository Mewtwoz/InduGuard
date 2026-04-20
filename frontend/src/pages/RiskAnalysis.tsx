import { useEffect, useState } from 'react'
import { Header } from '../components/layout/Header'
import { RiskBadge, riskLevel } from '../components/shared/RiskBadge'
import { MOCK } from '../api/mock'
import { api } from '../api/client'
import type { GraphormerOutput } from '../types'
import {
  RadarChart, Radar, PolarGrid, PolarAngleAxis,
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell,
} from 'recharts'

const RISK_COLOR = (v: number) => v >= 0.85 ? '#ef4444' : v >= 0.65 ? '#f97316' : v >= 0.40 ? '#f59e0b' : '#22c55e'

const RADAR_DATA = [
  { subject: 'Buffer Safety', A: 0.91 }, { subject: 'Auth Control', A: 0.88 },
  { subject: 'Proto Parsing', A: 0.82 }, { subject: 'Crypto Use', A: 0.31 },
  { subject: 'File Safety', A: 0.19 },   { subject: 'PLC Safety', A: 0.91 },
]

const FUNC_RISK = [
  { name: 's7comm_recv',     risk: 0.912 }, { name: 'modbus_handler', risk: 0.743 },
  { name: 'cip_parse',      risk: 0.681 }, { name: 'auth_check',     risk: 0.320 },
  { name: 'coil_write_req', risk: 0.855 }, { name: 'firmware_update',risk: 0.777 },
]

const HEATMAP_ROWS = ['Overflow_Buffer_Copy','Unauthenticated_Coil_Write','Unbounded_Protocol_Parse','Socket_Init','Register_Read']
const HEATMAP_COLS = ['s7comm_recv','modbus_handler','cip_parse','coil_write_req','firmware_update','auth_check']
const HEATMAP_DATA = [
  [0.94, 0.12, 0.55, 0.08, 0.22, 0.04],
  [0.91, 0.18, 0.20, 0.89, 0.15, 0.03],
  [0.89, 0.74, 0.68, 0.11, 0.09, 0.02],
  [0.58, 0.45, 0.62, 0.31, 0.44, 0.11],
  [0.28, 0.62, 0.19, 0.71, 0.24, 0.08],
]

function HeatCell({ v }: { v: number }) {
  const bg = v >= 0.85 ? '#7f1d1d' : v >= 0.65 ? '#7c2d12' : v >= 0.40 ? '#78350f' : '#14532d'
  const text = v >= 0.85 ? '#fca5a5' : v >= 0.65 ? '#fdba74' : v >= 0.40 ? '#fde68a' : '#86efac'
  return (
    <td className="px-2 py-1.5 text-center" style={{ backgroundColor: bg }}>
      <span className="text-[10px] font-mono font-semibold" style={{ color: text }}>{(v * 100).toFixed(0)}</span>
    </td>
  )
}

export function RiskAnalysis() {
  const [out, setOut] = useState<GraphormerOutput>(MOCK.graphormerOutput)
  const [beta] = useState(0.15)

  useEffect(() => {
    api.graphormer.infer(out.functionName).then(result => {
      if (result?.topEntities) setOut(result)
    })
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  return (
    <div>
      <Header title="Risk Analysis" subtitle="Module 4 — Graphormer + Composite Risk Score ρ_r (§3.4, Eq. 5-8)" />
      <div className="p-6 space-y-5">

        {/* Top metrics */}
        <div className="grid grid-cols-4 gap-4">
          {[
            { label: 'Graph Risk Score',    value: (out.graphRisk * 100).toFixed(1) + '%', sub: out.functionName,       color: 'text-red-400' },
            { label: 'Verdict',             value: out.isVulnerable ? 'VULNERABLE' : 'BENIGN', sub: 'binary classification', color: out.isVulnerable ? 'text-red-400' : 'text-green-400' },
            { label: 'Embedding Dim',       value: out.nodeEmbeddingDim, sub: 'd_model = 256',  color: 'text-brand-400' },
            { label: 'Inference Latency',   value: out.latencyMs + ' ms', sub: 'per function', color: 'text-blue-400' },
          ].map(({ label, value, sub, color }) => (
            <div key={label} className="card">
              <p className={`text-2xl font-bold ${color}`}>{value}</p>
              <p className="text-xs text-slate-400 mt-0.5">{label}</p>
              <p className="text-[10px] text-slate-600 mt-0.5">{sub}</p>
            </div>
          ))}
        </div>

        <div className="grid grid-cols-3 gap-4">
          {/* Per-function risk bar chart */}
          <div className="card col-span-2">
            <p className="text-sm font-medium text-slate-200 mb-4">Per-function composite risk ρ_r</p>
            <ResponsiveContainer width="100%" height={180}>
              <BarChart data={FUNC_RISK} layout="vertical">
                <XAxis type="number" domain={[0, 1]} tick={{ fill: '#64748b', fontSize: 10 }} axisLine={false} tickLine={false} tickFormatter={v => `${(v * 100).toFixed(0)}%`} />
                <YAxis type="category" dataKey="name" tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }} width={120} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 8 }}
                  formatter={(v: number) => [`${(v * 100).toFixed(1)}%`, 'Risk']} />
                <Bar dataKey="risk" radius={[0, 6, 6, 0]}>
                  {FUNC_RISK.map((d, i) => <Cell key={i} fill={RISK_COLOR(d.risk)} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>

          {/* Radar chart */}
          <div className="card">
            <p className="text-sm font-medium text-slate-200 mb-2">Risk domain profile</p>
            <ResponsiveContainer width="100%" height={200}>
              <RadarChart data={RADAR_DATA}>
                <PolarGrid stroke="#334155" />
                <PolarAngleAxis dataKey="subject" tick={{ fill: '#64748b', fontSize: 9 }} />
                <Radar dataKey="A" stroke="#f97316" fill="#f97316" fillOpacity={0.25} strokeWidth={2} />
              </RadarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Heatmap */}
        <div className="card overflow-x-auto">
          <p className="text-sm font-medium text-slate-200 mb-4">
            Risk heatmap — entity × function (composite ρ_r)
            <span className="ml-3 text-xs text-slate-500">β = {beta} (PageRank damping)</span>
          </p>
          <table className="text-xs border-collapse w-full min-w-max">
            <thead>
              <tr>
                <th className="text-left text-slate-500 font-medium px-2 pb-2 w-48">Entity \ Function</th>
                {HEATMAP_COLS.map(c => (
                  <th key={c} className="text-center text-[10px] text-slate-400 font-medium px-2 pb-2 font-mono">{c.slice(0, 12)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {HEATMAP_ROWS.map((row, ri) => (
                <tr key={row}>
                  <td className="px-2 py-1.5 text-[10px] text-amber-300 font-mono font-medium">{row}</td>
                  {HEATMAP_DATA[ri].map((v, ci) => <HeatCell key={ci} v={v} />)}
                </tr>
              ))}
            </tbody>
          </table>
          <div className="flex items-center gap-3 mt-3">
            <span className="text-[10px] text-slate-500">Risk scale:</span>
            {[['Critical ≥85%','#7f1d1d','#fca5a5'],['High ≥65%','#7c2d12','#fdba74'],['Med ≥40%','#78350f','#fde68a'],['Low <40%','#14532d','#86efac']].map(([l,bg,txt]) => (
              <span key={l} className="text-[10px] px-2 py-0.5 rounded" style={{ backgroundColor: bg, color: txt }}>{l}</span>
            ))}
          </div>
        </div>

        {/* Top-K entities */}
        <div className="card">
          <p className="text-sm font-medium text-slate-200 mb-4">Top-5 risky entities — {out.functionName}</p>
          <div className="space-y-2">
            {out.topEntities.map((e, i) => (
              <div key={e.entityId} className="flex items-center gap-4 bg-slate-800/40 rounded-lg px-4 py-2.5">
                <span className="text-slate-600 font-bold text-sm w-5">#{i + 1}</span>
                <div className="flex-1 min-w-0">
                  <p className="text-sm font-mono text-slate-200">{e.entityName}</p>
                  <p className="text-[10px] text-amber-400 font-mono">{e.label}</p>
                </div>
                <div className="flex items-center gap-4">
                  <div className="text-right">
                    <p className="text-[10px] text-slate-500">Inherent</p>
                    <p className="text-xs font-mono" style={{ color: RISK_COLOR(e.inherentRisk) }}>{(e.inherentRisk * 100).toFixed(0)}%</p>
                  </div>
                  <div className="text-right">
                    <p className="text-[10px] text-slate-500">Composite</p>
                    <RiskBadge level={riskLevel(e.compositeRisk)} score={e.compositeRisk} size="sm" />
                  </div>
                  <div className="flex gap-1">
                    {e.cveMatches.map(c => <span key={c} className="text-[9px] font-mono bg-red-950/40 text-red-300 px-1.5 py-0.5 rounded border border-red-800/30">{c}</span>)}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>

      </div>
    </div>
  )
}
