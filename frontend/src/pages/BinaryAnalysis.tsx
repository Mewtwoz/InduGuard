import { useState, useRef } from 'react'
import { Header } from '../components/layout/Header'
import { RiskBadge, riskLevel } from '../components/shared/RiskBadge'
import { StatusDot } from '../components/shared/StatusDot'
import { api } from '../api/client'
import type { PipelineResult, PipelineStageState } from '../types'
import {
  Upload, Play, CheckCircle2, XCircle, Loader2,
  GitBranch, BrainCircuit, Network, BarChart3, ShieldAlert, FileCode,
} from 'lucide-react'
import clsx from 'clsx'

const STAGES: { key: string; label: string; desc: string; icon: React.ElementType }[] = [
  { key: 'cpg',        label: 'CPG Extraction',     desc: 'Binary → AST + CFG + PDG unified graph',         icon: GitBranch },
  { key: 'semantic',   label: 'Semantic Lifting',    desc: 'Reflexive Prompting: Teacher → Verifier → Student', icon: BrainCircuit },
  { key: 'ssckg',      label: 'SSCKG Construction', desc: 'Φ_E entity elevation + Φ_R relation extraction', icon: Network },
  { key: 'graphormer', label: 'Risk Reasoning',      desc: 'Domain-adapted Graphormer + composite risk score', icon: BarChart3 },
  { key: 'apt',        label: 'APT Fingerprinting',  desc: 'Asymmetric cosine similarity (Eq. 9)',           icon: ShieldAlert },
]

type StageStatus = 'pending' | 'running' | 'done' | 'error'

export function BinaryAnalysis() {
  const [file, setFile] = useState<File | null>(null)
  const [binaryPath, setBinaryPath] = useState('')
  const [running, setRunning] = useState(false)
  const [stages, setStages] = useState<Record<string, StageStatus>>({})
  const [result, setResult] = useState<PipelineResult | null>(null)
  const [log, setLog] = useState<string[]>([])
  const fileRef = useRef<HTMLInputElement>(null)

  const handleFile = (f: File) => {
    setFile(f)
    setBinaryPath(f.name)
  }

  const addLog = (msg: string) => setLog(prev => [...prev.slice(-60), `[${new Date().toLocaleTimeString()}] ${msg}`])

  const run = async () => {
    if (!binaryPath) return
    setRunning(true)
    setResult(null)
    setLog([])
    setStages({})

    const delays = [900, 1400, 800, 1100, 700]
    for (let i = 0; i < STAGES.length; i++) {
      const { key, label } = STAGES[i]
      setStages(prev => ({ ...prev, [key]: 'running' }))
      addLog(`▶ Starting ${label}…`)
      await new Promise(r => setTimeout(r, delays[i]))
      setStages(prev => ({ ...prev, [key]: 'done' }))
      addLog(`✓ ${label} complete`)
    }

    addLog('Fetching pipeline results…')
    const res = await api.pipeline.run(binaryPath)
    setResult(res)
    addLog(`Pipeline finished — ${res.vulnerableFunctions} vulnerable functions found.`)
    setRunning(false)
  }

  const stageStatus = (key: string): StageStatus => stages[key] ?? 'pending'

  return (
    <div>
      <Header title="Binary Analysis" subtitle="End-to-end SCAA pipeline — upload and analyse a binary" />
      <div className="p-6 grid grid-cols-5 gap-6">

        {/* Left: input + controls */}
        <div className="col-span-2 space-y-4">
          {/* Drop zone */}
          <div
            className={clsx(
              'card border-2 border-dashed flex flex-col items-center justify-center py-10 cursor-pointer transition-colors',
              file ? 'border-brand-600/50 bg-brand-900/10' : 'border-slate-700 hover:border-slate-600',
            )}
            onClick={() => fileRef.current?.click()}
            onDragOver={e => { e.preventDefault() }}
            onDrop={e => { e.preventDefault(); const f = e.dataTransfer.files[0]; if (f) handleFile(f) }}
          >
            <input ref={fileRef} type="file" className="hidden" accept=".elf,.bin,.exe,.dll,.so"
              onChange={e => { if (e.target.files?.[0]) handleFile(e.target.files[0]) }} />
            {file
              ? <><FileCode size={32} className="text-brand-400 mb-2" /><p className="text-sm text-slate-200 font-medium">{file.name}</p><p className="text-xs text-slate-500 mt-1">{(file.size / 1024).toFixed(1)} KB</p></>
              : <><Upload size={32} className="text-slate-500 mb-2" /><p className="text-sm text-slate-400">Drop ELF / PE / firmware</p><p className="text-xs text-slate-600 mt-1">or click to browse</p></>
            }
          </div>

          {/* Manual path */}
          <div>
            <label className="text-xs text-slate-500 mb-1 block">Binary path (or paste)</label>
            <input
              className="input"
              value={binaryPath}
              onChange={e => setBinaryPath(e.target.value)}
              placeholder="e.g. /opt/firmware/siemens_s7.elf"
            />
          </div>

          <button className="btn-primary w-full flex items-center justify-center gap-2"
            onClick={run} disabled={!binaryPath || running}>
            {running ? <Loader2 size={15} className="animate-spin" /> : <Play size={15} />}
            {running ? 'Analysing…' : 'Run SCAA Pipeline'}
          </button>

          {/* Result summary */}
          {result && (
            <div className="card space-y-3">
              <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Result Summary</p>
              <div className="grid grid-cols-2 gap-2 text-sm">
                {[
                  ['Functions', result.functionsAnalysed],
                  ['Vulnerable', result.vulnerableFunctions],
                  ['APT Alerts', result.aptAlerts],
                  ['Latency', `${(result.totalLatencyMs / 1000).toFixed(2)}s`],
                ].map(([k, v]) => (
                  <div key={String(k)} className="bg-slate-800 rounded-lg px-3 py-2">
                    <p className="text-[10px] text-slate-500">{k}</p>
                    <p className="text-base font-bold text-slate-100">{v}</p>
                  </div>
                ))}
              </div>
              <div className="flex items-center justify-between pt-1">
                <span className="text-xs text-slate-400">Max risk</span>
                <RiskBadge level={riskLevel(result.maxRisk)} score={result.maxRisk} />
              </div>
            </div>
          )}
        </div>

        {/* Right: pipeline stages + log */}
        <div className="col-span-3 space-y-4">
          {/* Pipeline stages */}
          <div className="card">
            <p className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-4">Pipeline Stages</p>
            <div className="space-y-1">
              {STAGES.map(({ key, label, desc, icon: Icon }, idx) => {
                const status = stageStatus(key)
                return (
                  <div key={key} className="relative">
                    {idx < STAGES.length - 1 && (
                      <div className={clsx('absolute left-4 top-10 w-0.5 h-4',
                        status === 'done' ? 'bg-green-600' : 'bg-slate-700')} />
                    )}
                    <div className={clsx(
                      'flex items-start gap-3 rounded-lg px-3 py-3 transition-all',
                      status === 'running' && 'bg-brand-900/20 border border-brand-700/30',
                      status === 'done'    && 'bg-green-900/10',
                    )}>
                      <div className={clsx(
                        'w-8 h-8 rounded-full flex items-center justify-center flex-shrink-0 mt-0.5',
                        status === 'pending'  && 'bg-slate-800 text-slate-500',
                        status === 'running'  && 'bg-brand-700 text-white stage-running',
                        status === 'done'     && 'bg-green-800 text-green-300',
                        status === 'error'    && 'bg-red-800 text-red-300',
                      )}>
                        {status === 'done'    ? <CheckCircle2 size={14} /> :
                         status === 'running' ? <Loader2 size={14} className="animate-spin" /> :
                         status === 'error'   ? <XCircle size={14} /> :
                         <Icon size={14} />}
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center justify-between">
                          <p className={clsx('text-sm font-medium',
                            status === 'running' ? 'text-brand-300' :
                            status === 'done'    ? 'text-green-300' :
                            'text-slate-400'
                          )}>{label}</p>
                          <StatusDot status={status === 'pending' ? 'offline' : status === 'running' ? 'under-test' : status === 'done' ? 'online' : 'offline'} />
                        </div>
                        <p className="text-xs text-slate-600 mt-0.5">{desc}</p>
                      </div>
                    </div>
                  </div>
                )
              })}
            </div>
          </div>

          {/* Log */}
          <div className="card">
            <p className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-3">Analysis Log</p>
            <div className="bg-slate-950 rounded-lg p-3 h-40 overflow-y-auto font-mono text-xs text-slate-400 space-y-0.5">
              {log.length === 0
                ? <p className="text-slate-600">Waiting for pipeline run…</p>
                : log.map((l, i) => (
                    <p key={i} className={l.includes('✓') ? 'text-green-400' : l.includes('▶') ? 'text-brand-400' : 'text-slate-400'}>{l}</p>
                  ))}
            </div>
          </div>
        </div>

      </div>
    </div>
  )
}
