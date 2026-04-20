import { useEffect, useState } from 'react'
import { Header } from '../components/layout/Header'
import { RiskBadge, riskLevel } from '../components/shared/RiskBadge'
import { MOCK } from '../api/mock'
import { api } from '../api/client'
import type { SSCKGEntity, SSCKGraph } from '../types'
import clsx from 'clsx'

const ENTITY_LAYOUT: Record<string, { x: number; y: number }> = {
  e0: { x: 120, y: 240 }, e1: { x: 300, y: 140 }, e2: { x: 480, y: 100 },
  e3: { x: 480, y: 300 }, e4: { x: 300, y: 360 },
}
const RELATION_COLORS: Record<string, string> = {
  taints:       '#ef4444', reaches: '#f97316', vulnerable_to: '#dc2626',
  calls:        '#6366f1', depends_on: '#8b5cf6', imports: '#a78bfa',
  reads_from:   '#22c55e', writes_to: '#f59e0b',
}

function riskColor(risk: number) {
  if (risk >= 0.85) return '#ef4444'
  if (risk >= 0.65) return '#f97316'
  if (risk >= 0.40) return '#f59e0b'
  return '#22c55e'
}

export function SSCKGExplorer() {
  const [ssckg, setSsckg] = useState<SSCKGraph>(MOCK.ssckg)
  const [selectedEntity, setSelectedEntity] = useState<SSCKGEntity | null>(null)
  const [hiddenTypes, setHiddenTypes] = useState<Set<string>>(new Set())
  const [highlightTaint, setHighlightTaint] = useState(false)

  useEffect(() => {
    api.ssckg.transform('s7comm_recv').then(result => {
      if (result?.entities?.length) setSsckg(result)
    })
  }, [])

  const toggleType = (t: string) =>
    setHiddenTypes(prev => { const s = new Set(prev); s.has(t) ? s.delete(t) : s.add(t); return s })

  const visibleRelations = ssckg.relations.filter(r => {
    if (hiddenTypes.has(r.type)) return false
    if (highlightTaint) return ['taints','reaches','vulnerable_to'].includes(r.type)
    return true
  })

  return (
    <div>
      <Header title="SSCKG Explorer" subtitle="Module 3 — Software Supply Chain Knowledge Graph (§3.3)" />
      <div className="p-6 grid grid-cols-4 gap-4">

        {/* Controls */}
        <div className="col-span-1 space-y-4">
          <div className="card">
            <p className="section-title">Relation Types</p>
            <div className="space-y-1.5">
              {Object.entries(RELATION_COLORS).map(([type, color]) => (
                <label key={type} className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={!hiddenTypes.has(type)} onChange={() => toggleType(type)} className="sr-only" />
                  <div className="w-3 h-3 rounded-sm flex-shrink-0" style={{ backgroundColor: hiddenTypes.has(type) ? '#374151' : color }} />
                  <span className="text-xs text-slate-300 font-mono">{type}</span>
                  <span className="text-xs text-slate-600 ml-auto">{ssckg.relations.filter(r => r.type === type).length}</span>
                </label>
              ))}
            </div>
            <button onClick={() => setHighlightTaint(!highlightTaint)}
              className={clsx('w-full mt-3 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors border',
                highlightTaint ? 'bg-red-900/40 border-red-700/50 text-red-300' : 'border-slate-700 text-slate-400 hover:text-slate-200')}>
              {highlightTaint ? '● Taint paths only' : 'Show taint paths only'}
            </button>
          </div>

          <div className="card">
            <p className="section-title">Graph Stats</p>
            <div className="space-y-1 text-sm">
              <div className="flex justify-between"><span className="text-slate-500">Entities</span><span className="text-slate-200">{ssckg.entities.length}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Relations</span><span className="text-slate-200">{ssckg.relations.length}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Taint paths</span><span className="text-red-400">{ssckg.relations.filter(r => r.type === 'taints').length}</span></div>
            </div>
          </div>

          {selectedEntity && (
            <div className="card">
              <p className="section-title">Entity Detail</p>
              <div className="space-y-2 text-xs">
                <p className="font-mono text-brand-300">{selectedEntity.name}</p>
                <div className="flex justify-between">
                  <span className="text-slate-500">Behavior</span>
                  <span className="text-amber-300 font-mono text-[10px]">{selectedEntity.behaviorLabel}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Tier</span>
                  <span className="text-slate-200">{selectedEntity.tier}</span>
                </div>
                <div className="flex justify-between items-center">
                  <span className="text-slate-500">Composite risk</span>
                  <RiskBadge level={riskLevel(selectedEntity.compositeRisk)} score={selectedEntity.compositeRisk} size="sm" />
                </div>
                {selectedEntity.cveMatches.length > 0 && (
                  <div>
                    <span className="text-slate-500">CVE matches</span>
                    <div className="mt-1 space-y-0.5">
                      {selectedEntity.cveMatches.map(c => (
                        <span key={c} className="block text-[10px] font-mono bg-red-950/40 text-red-300 rounded px-1.5 py-0.5">{c}</span>
                      ))}
                    </div>
                  </div>
                )}
                <p className="text-slate-600 italic">{selectedEntity.description}</p>
              </div>
            </div>
          )}
        </div>

        {/* Graph */}
        <div className="col-span-3">
          <div className="card p-0 overflow-hidden" style={{ height: 520 }}>
            <svg width="100%" height="100%">
              <defs>
                {Object.entries(RELATION_COLORS).map(([t, c]) => (
                  <marker key={t} id={`sarr-${t}`} markerWidth="8" markerHeight="8" refX="14" refY="3" orient="auto">
                    <path d="M0,0 L0,6 L8,3 z" fill={c} opacity="0.8" />
                  </marker>
                ))}
              </defs>

              {/* Relations */}
              {visibleRelations.map((r, i) => {
                const s = ENTITY_LAYOUT[r.src], d = ENTITY_LAYOUT[r.dst]
                if (!s || !d) return null
                const color = RELATION_COLORS[r.type] ?? '#64748b'
                const isTaint = ['taints','reaches'].includes(r.type)
                const mx = (s.x + d.x) / 2, my = (s.y + d.y) / 2 - 20
                return (
                  <g key={i}>
                    <path d={`M ${s.x} ${s.y} Q ${mx} ${my} ${d.x} ${d.y}`}
                      stroke={color} strokeWidth={isTaint ? 2.5 : 1.5} strokeOpacity={isTaint ? 0.9 : 0.5}
                      fill="none" markerEnd={`url(#sarr-${r.type})`}
                      strokeDasharray={r.type === 'vulnerable_to' ? '4,3' : undefined} />
                    <text x={mx} y={my - 4} textAnchor="middle" fill={color} fontSize={8} opacity={0.7}>{r.type}</text>
                  </g>
                )
              })}

              {/* Entities */}
              {ssckg.entities.map(e => {
                const pos = ENTITY_LAYOUT[e.id]
                if (!pos) return null
                const risk = e.compositeRisk
                const color = riskColor(risk)
                const isSelected = selectedEntity?.id === e.id
                const r = 30 + risk * 10

                return (
                  <g key={e.id} transform={`translate(${pos.x},${pos.y})`}
                    className="cursor-pointer" onClick={() => setSelectedEntity(e)}>
                    {/* Risk halo */}
                    <circle cx={0} cy={0} r={r + 8} fill={color} opacity={0.07} />
                    <circle cx={0} cy={0} r={r}
                      fill={isSelected ? color + '30' : '#1e293b'}
                      stroke={color} strokeWidth={isSelected ? 2.5 : 1.5} />
                    {/* Risk arc */}
                    <circle cx={0} cy={0} r={r - 4} fill="none"
                      stroke={color} strokeWidth={3} strokeOpacity={0.4}
                      strokeDasharray={`${risk * 2 * Math.PI * (r - 4)} ${2 * Math.PI * (r - 4)}`}
                      strokeLinecap="round"
                      transform="rotate(-90)" />
                    <text textAnchor="middle" y={-6} fill={color} fontSize={8} fontWeight="700">{e.name.slice(0, 14)}</text>
                    <text textAnchor="middle" y={6} fill="#94a3b8" fontSize={7} className="font-mono">{e.behaviorLabel.slice(0, 18)}</text>
                    <text textAnchor="middle" y={17} fill={color} fontSize={9} fontWeight="600">{(risk * 100).toFixed(0)}%</text>
                  </g>
                )
              })}
            </svg>
          </div>

          {/* Entity table */}
          <div className="card mt-4">
            <p className="section-title">Entity Risk Summary</p>
            <table className="w-full text-xs">
              <thead>
                <tr className="text-[10px] text-slate-500 uppercase border-b border-slate-800">
                  <th className="text-left pb-2 font-medium">Entity</th>
                  <th className="text-left pb-2 font-medium">Label</th>
                  <th className="text-left pb-2 font-medium">Inherent</th>
                  <th className="text-left pb-2 font-medium">Composite</th>
                  <th className="text-left pb-2 font-medium">CVE</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/50">
                {[...ssckg.entities].sort((a, b) => b.compositeRisk - a.compositeRisk).map(e => (
                  <tr key={e.id} className="hover:bg-slate-800/30 cursor-pointer transition-colors"
                    onClick={() => setSelectedEntity(e)}>
                    <td className="py-2 font-mono text-slate-300">{e.name.slice(0, 22)}</td>
                    <td className="py-2 text-amber-400 font-mono text-[10px]">{e.behaviorLabel.slice(0, 28)}</td>
                    <td className="py-2"><span className="font-mono" style={{ color: riskColor(e.inherentRisk) }}>{(e.inherentRisk * 100).toFixed(0)}%</span></td>
                    <td className="py-2"><RiskBadge level={riskLevel(e.compositeRisk)} score={e.compositeRisk} size="sm" /></td>
                    <td className="py-2">{e.cveMatches.map(c => <span key={c} className="font-mono text-[9px] text-red-300 bg-red-950/30 px-1 rounded mr-1">{c}</span>)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  )
}
