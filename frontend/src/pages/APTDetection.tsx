import { useEffect, useState } from 'react'
import { Header } from '../components/layout/Header'
import { RiskBadge } from '../components/shared/RiskBadge'
import { MOCK } from '../api/mock'
import { api } from '../api/client'
import type { APTFingerprint, APTAlert } from '../types'
import { ShieldAlert, Database, Radar, CheckCircle2, XCircle } from 'lucide-react'
import clsx from 'clsx'
import {
  RadarChart, Radar as ReRadar, PolarGrid, PolarAngleAxis,
  ResponsiveContainer, Tooltip,
} from 'recharts'

const SIM_BAR_COLOR = (v: number) => v >= 0.85 ? '#ef4444' : v >= 0.72 ? '#f97316' : v >= 0.60 ? '#f59e0b' : '#6366f1'

const TAU = 0.72

const RADAR_COMPARISONS = [
  { subject: 'Coil Write',   Stuxnet: 0.92, Target: 0.91 },
  { subject: 'S7 Protocol',  Stuxnet: 0.88, Target: 0.85 },
  { subject: 'DLL Inject',   Stuxnet: 0.75, Target: 0.62 },
  { subject: 'Auth Bypass',  Stuxnet: 0.81, Target: 0.78 },
  { subject: 'Net Exfil',    Stuxnet: 0.43, Target: 0.39 },
  { subject: 'Crypto',       Stuxnet: 0.67, Target: 0.71 },
]

export function APTDetection() {
  const [fps, setFps] = useState<APTFingerprint[]>(MOCK.fingerprints)
  const [selectedFP, setSelectedFP] = useState<APTFingerprint>(MOCK.fingerprints[0])
  const [alerts] = useState<APTAlert[]>(MOCK.aptAlerts)

  useEffect(() => {
    api.apt.fingerprints().then(list => {
      if (list.length > 0) {
        setFps(list)
        setSelectedFP(list[0])
      }
    })
  }, [])

  return (
    <div>
      <Header title="APT Detection" subtitle="Module 5 — APT Fingerprinting via Subgraph Similarity (§3.5, Eq. 9)" />
      <div className="p-6 grid grid-cols-3 gap-5">

        {/* Fingerprint library */}
        <div className="col-span-1 space-y-3">
          <div className="card">
            <div className="flex items-center gap-2 mb-4">
              <Database size={14} className="text-brand-400" />
              <p className="text-sm font-medium text-slate-200">Fingerprint Library</p>
              <span className="ml-auto text-[10px] text-slate-500">{fps.length} loaded</span>
            </div>
            <div className="space-y-2">
              {fps.map(fp => (
                <div key={fp.aptId}
                  onClick={() => setSelectedFP(fp)}
                  className={clsx(
                    'rounded-lg border px-3 py-2.5 cursor-pointer transition-all',
                    selectedFP.aptId === fp.aptId
                      ? 'border-brand-600/50 bg-brand-900/20'
                      : 'border-slate-700/50 hover:border-slate-600',
                  )}>
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <p className="text-sm font-semibold text-slate-200">{fp.family}</p>
                      <p className="text-[10px] text-slate-500 mt-0.5 font-mono">{fp.aptId}</p>
                    </div>
                    <div className="flex flex-col items-end gap-1">
                      {fp.hasEmbeddings
                        ? <CheckCircle2 size={13} className="text-green-400" />
                        : <XCircle size={13} className="text-slate-600" />}
                      <span className="text-[9px] text-slate-600">{fp.entityCount} entities</span>
                    </div>
                  </div>
                  <p className="text-[10px] text-slate-500 mt-1 line-clamp-2">{fp.description}</p>
                  <div className="flex flex-wrap gap-1 mt-1.5">
                    {fp.mitreTechniques.map(t => (
                      <span key={t} className="text-[9px] bg-brand-900/40 text-brand-300 px-1.5 py-0.5 rounded-full border border-brand-700/30 font-mono">{t}</span>
                    ))}
                    {fp.cve.map(c => (
                      <span key={c} className="text-[9px] bg-red-950/40 text-red-300 px-1.5 py-0.5 rounded-full border border-red-800/30 font-mono">{c}</span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Threshold */}
          <div className="card">
            <p className="section-title">Alert Threshold τ_apt</p>
            <div className="text-3xl font-bold text-brand-400 mb-1">{TAU}</div>
            <p className="text-xs text-slate-500">Calibrated via Youden's J on validation set (FPR ≤ 5%)</p>
            <div className="mt-3 flex gap-2 text-xs text-center">
              <div className="flex-1 bg-green-900/20 rounded-lg py-1.5 border border-green-800/30">
                <p className="text-green-300 font-semibold">J = 0.847</p>
                <p className="text-slate-600 text-[10px]">Youden's J</p>
              </div>
              <div className="flex-1 bg-blue-900/20 rounded-lg py-1.5 border border-blue-800/30">
                <p className="text-blue-300 font-semibold">2.1%</p>
                <p className="text-slate-600 text-[10px]">Actual FPR</p>
              </div>
            </div>
          </div>
        </div>

        {/* Similarity results + radar */}
        <div className="col-span-2 space-y-4">
          {/* Similarity bars */}
          <div className="card">
            <div className="flex items-center gap-2 mb-4">
              <Radar size={14} className="text-brand-400" />
              <p className="text-sm font-medium text-slate-200">Similarity Scores — siemens_s7_fw.elf</p>
              <span className="ml-auto text-xs text-slate-500">τ = {TAU}</span>
            </div>
            <div className="space-y-3">
              {[
                { aptId: 'stuxnet_s7comm',     family: 'Stuxnet',     sim: 0.887 },
                { aptId: 'havex_opc_scan',     family: 'HAVEX',       sim: 0.743 },
                { aptId: 'triton_safetybypass',family: 'TRITON',      sim: 0.608 },
                { aptId: 'blackenergy_modbus', family: 'BlackEnergy', sim: 0.431 },
              ].map(({ aptId, family, sim }) => (
                <div key={aptId}>
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-sm text-slate-300 font-medium">{family}</span>
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-mono" style={{ color: SIM_BAR_COLOR(sim) }}>{(sim * 100).toFixed(1)}%</span>
                      {sim >= TAU
                        ? <span className="text-[10px] bg-red-900/40 text-red-300 border border-red-700/40 rounded-full px-2 py-0.5">ALERT</span>
                        : <span className="text-[10px] bg-slate-800 text-slate-500 rounded-full px-2 py-0.5">below τ</span>}
                    </div>
                  </div>
                  <div className="relative h-3 bg-slate-800 rounded-full overflow-hidden">
                    <div className="h-full rounded-full transition-all"
                      style={{ width: `${sim * 100}%`, backgroundColor: SIM_BAR_COLOR(sim) }} />
                    <div className="absolute top-0 bottom-0 w-0.5 bg-yellow-400/70"
                      style={{ left: `${TAU * 100}%` }} />
                  </div>
                </div>
              ))}
              <p className="text-[10px] text-yellow-400/70 flex items-center gap-1">
                <span className="inline-block w-3 h-0.5 bg-yellow-400/70" /> τ threshold
              </p>
            </div>
          </div>

          {/* Radar comparison */}
          <div className="card">
            <p className="text-sm font-medium text-slate-200 mb-1">
              Behavioural match — <span className="text-brand-400">{selectedFP.family}</span> vs. target
            </p>
            <p className="text-xs text-slate-500 mb-3">Per-domain embedding cosine similarity — Eq. 9 breakdown</p>
            <ResponsiveContainer width="100%" height={220}>
              <RadarChart data={RADAR_COMPARISONS}>
                <PolarGrid stroke="#334155" />
                <PolarAngleAxis dataKey="subject" tick={{ fill: '#64748b', fontSize: 10 }} />
                <Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 8 }} />
                <ReRadar dataKey="Stuxnet" stroke="#ef4444" fill="#ef4444" fillOpacity={0.15} strokeWidth={2} name="Fingerprint" />
                <ReRadar dataKey="Target"  stroke="#6366f1" fill="#6366f1" fillOpacity={0.15} strokeWidth={2} name="Target" />
              </RadarChart>
            </ResponsiveContainer>
            <div className="flex gap-4 justify-center text-xs mt-1">
              <div className="flex items-center gap-1.5"><div className="w-3 h-0.5 bg-red-500 rounded" /><span className="text-slate-400">Fingerprint ({selectedFP.family})</span></div>
              <div className="flex items-center gap-1.5"><div className="w-3 h-0.5 bg-brand-500 rounded" /><span className="text-slate-400">Target binary</span></div>
            </div>
          </div>

          {/* Alerts */}
          <div className="card">
            <div className="flex items-center gap-2 mb-4">
              <ShieldAlert size={14} className="text-red-400" />
              <p className="text-sm font-medium text-slate-200">Active Alerts</p>
              <span className="ml-auto text-xs bg-red-900/40 text-red-300 border border-red-700/40 rounded-full px-2 py-0.5">{alerts.length} alerts</span>
            </div>
            <div className="space-y-2">
              {alerts.map((a, i) => (
                <div key={i} className="flex items-center gap-4 bg-slate-800/40 rounded-lg px-4 py-2.5 border border-red-900/30">
                  <div className="flex-1">
                    <div className="flex items-center gap-2 mb-0.5">
                      <p className="text-sm font-semibold text-slate-200">{a.family}</p>
                      <RiskBadge level={a.severity} size="sm" />
                    </div>
                    <p className="text-[10px] font-mono text-slate-500">{a.binaryPath}</p>
                  </div>
                  <div className="text-right">
                    <p className="text-sm font-bold" style={{ color: SIM_BAR_COLOR(a.similarity) }}>{(a.similarity * 100).toFixed(1)}%</p>
                    <p className="text-[10px] text-slate-500">{new Date(a.timestamp).toLocaleTimeString()}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
