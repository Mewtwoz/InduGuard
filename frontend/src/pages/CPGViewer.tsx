import { useState, useRef, useEffect } from 'react'
import { Header } from '../components/layout/Header'
import { api } from '../api/client'
import type { CPGraph, CPGNode, CPGEdge } from '../types'
import { MOCK } from '../api/mock'
import { RefreshCw, ZoomIn, ZoomOut, Filter } from 'lucide-react'
import clsx from 'clsx'

const EDGE_COLORS: Record<string, string> = {
  AST: '#6366f1', CFG: '#22c55e', PDG: '#f97316', CDG: '#f59e0b', CALL: '#06b6d4',
}
const NODE_COLORS: Record<string, string> = {
  METHOD: '#818cf8', CALL: '#fb923c', IDENTIFIER: '#34d399',
  LITERAL: '#a78bfa', RETURN: '#f87171', BLOCK: '#94a3b8',
}

const LAYOUT_NODES: CPGNode[] = MOCK.cpg.nodes.map((n, i) => ({
  ...n,
  x: 80 + (i % 3) * 200 + (Math.floor(i / 3) % 2) * 100,
  y: 60 + Math.floor(i / 3) * 120,
}))

function layoutNodes(nodes: CPGNode[]): CPGNode[] {
  return nodes.map((n, i) => ({
    ...n,
    x: 80 + (i % 3) * 200 + (Math.floor(i / 3) % 2) * 100,
    y: 60 + Math.floor(i / 3) * 120,
  }))
}

export function CPGViewer() {
  const svgRef = useRef<SVGSVGElement>(null)
  const [cpg, setCpg] = useState<CPGraph>({ ...MOCK.cpg, nodes: LAYOUT_NODES })
  const [selected, setSelected] = useState<CPGNode | null>(null)
  const [visibleKinds, setVisibleKinds] = useState(new Set(['AST', 'CFG', 'PDG', 'CDG', 'CALL']))
  const [zoom, setZoom] = useState(1)
  const [fn, setFn] = useState('s7comm_recv')
  const [loading, setLoading] = useState(false)

  const loadCPG = async () => {
    setLoading(true)
    try {
      const result = await api.cpg.extract(cpg.binaryPath, fn)
      if (result?.nodes?.length) {
        setCpg({ ...result, nodes: layoutNodes(result.nodes) })
      }
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    api.cpg.list().then(names => {
      if (names?.length) setFn(prev => names.includes(prev) ? prev : names[0])
    })
  }, [])

  const toggleKind = (k: string) =>
    setVisibleKinds(prev => { const s = new Set(prev); s.has(k) ? s.delete(k) : s.add(k); return s })

  const visibleEdges = cpg.edges.filter(e => visibleKinds.has(e.kind))

  return (
    <div>
      <Header title="CPG Viewer" subtitle="Module 1 — Code Property Graph (AST + CFG + PDG)" />
      <div className="p-6 grid grid-cols-4 gap-4">

        {/* Controls */}
        <div className="col-span-1 space-y-4">
          <div className="card">
            <p className="section-title">Function</p>
            <select className="input" value={fn} onChange={e => setFn(e.target.value)}>
              {['s7comm_recv', 'modbus_handler', 'cip_parse', 'coil_write_req'].map(f =>
                <option key={f}>{f}</option>
              )}
            </select>
            <button className="btn-primary w-full mt-3 flex items-center justify-center gap-2"
              onClick={loadCPG} disabled={loading}>
              <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
              {loading ? 'Loading…' : 'Load CPG'}
            </button>
          </div>

          <div className="card">
            <p className="section-title">Edge Type Filter</p>
            <div className="space-y-2">
              {Object.entries(EDGE_COLORS).map(([kind, color]) => (
                <label key={kind} className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={visibleKinds.has(kind)}
                    onChange={() => toggleKind(kind)} className="sr-only" />
                  <div className={clsx('w-4 h-4 rounded-sm border-2 transition-all',
                    visibleKinds.has(kind) ? 'border-transparent' : 'border-slate-600 bg-transparent'
                  )} style={{ backgroundColor: visibleKinds.has(kind) ? color : undefined }} />
                  <span className="text-xs text-slate-300">{kind}</span>
                  <span className="text-xs text-slate-500 ml-auto">{cpg.edges.filter(e => e.kind === kind).length}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="card">
            <p className="section-title">Graph Stats</p>
            <div className="space-y-1 text-sm">
              <div className="flex justify-between"><span className="text-slate-500">Nodes</span><span className="text-slate-200">{cpg.nodes.length}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Edges</span><span className="text-slate-200">{cpg.edges.length}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Visible edges</span><span className="text-slate-200">{visibleEdges.length}</span></div>
            </div>
          </div>

          {selected && (
            <div className="card">
              <p className="section-title">Selected Node</p>
              <div className="space-y-1 text-xs">
                <div className="flex justify-between"><span className="text-slate-500">ID</span><span className="text-slate-200 font-mono">{selected.id}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Label</span>
                  <span className="font-medium" style={{ color: NODE_COLORS[selected.label] ?? '#94a3b8' }}>{selected.label}</span>
                </div>
                <div className="flex justify-between"><span className="text-slate-500">Line</span><span className="text-slate-200">{selected.line}</span></div>
                <div className="mt-2">
                  <p className="text-slate-500 mb-1">Code</p>
                  <code className="text-[10px] font-mono bg-slate-800 rounded p-2 block text-slate-300 break-all">{selected.code}</code>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Graph canvas */}
        <div className="col-span-3">
          <div className="card p-0 overflow-hidden relative" style={{ height: 520 }}>
            {/* Zoom controls */}
            <div className="absolute top-3 right-3 z-10 flex gap-1">
              <button onClick={() => setZoom(z => Math.min(z + 0.2, 3))} className="btn-ghost p-1.5 bg-slate-800 rounded-lg"><ZoomIn size={14} /></button>
              <button onClick={() => setZoom(z => Math.max(z - 0.2, 0.4))} className="btn-ghost p-1.5 bg-slate-800 rounded-lg"><ZoomOut size={14} /></button>
            </div>

            <svg ref={svgRef} width="100%" height="100%" className="graph-canvas">
              <defs>
                {Object.entries(EDGE_COLORS).map(([k, c]) => (
                  <marker key={k} id={`arrow-${k}`} markerWidth="8" markerHeight="8"
                    refX="6" refY="3" orient="auto">
                    <path d="M0,0 L0,6 L8,3 z" fill={c} opacity="0.8" />
                  </marker>
                ))}
              </defs>
              <g transform={`scale(${zoom})`}>
                {/* Edges */}
                {visibleEdges.map((e, i) => {
                  const s = cpg.nodes.find(n => n.id === e.src)
                  const d = cpg.nodes.find(n => n.id === e.dst)
                  if (!s?.x || !d?.x) return null
                  const color = EDGE_COLORS[e.kind] ?? '#64748b'
                  return (
                    <g key={i}>
                      <line x1={s.x} y1={s.y} x2={d.x! - 16} y2={d.y}
                        stroke={color} strokeWidth={1.5} strokeOpacity={0.6}
                        markerEnd={`url(#arrow-${e.kind})`} />
                      {e.label && (
                        <text x={(s.x + d.x!) / 2} y={(s.y! + d.y!) / 2 - 4}
                          fill={color} fontSize={9} textAnchor="middle" opacity={0.7}>
                          {e.label}
                        </text>
                      )}
                    </g>
                  )
                })}
                {/* Nodes */}
                {cpg.nodes.map(n => {
                  const color = NODE_COLORS[n.label] ?? '#94a3b8'
                  const isSelected = selected?.id === n.id
                  return (
                    <g key={n.id} transform={`translate(${n.x},${n.y})`}
                      className="cursor-pointer" onClick={() => setSelected(n)}>
                      <rect x={-60} y={-20} width={120} height={40} rx={8}
                        fill={isSelected ? color + '33' : '#1e293b'}
                        stroke={isSelected ? color : '#334155'}
                        strokeWidth={isSelected ? 2 : 1} />
                      <text y={-5} textAnchor="middle" fill={color} fontSize={9} fontWeight="600">{n.label}</text>
                      <text y={9} textAnchor="middle" fill="#94a3b8" fontSize={9}
                        className="font-mono">{n.code.slice(0, 22)}{n.code.length > 22 ? '…' : ''}</text>
                    </g>
                  )
                })}
              </g>
            </svg>

            {/* Legend */}
            <div className="absolute bottom-3 left-3 flex gap-3">
              {Object.entries(EDGE_COLORS).filter(([k]) => visibleKinds.has(k)).map(([kind, color]) => (
                <div key={kind} className="flex items-center gap-1">
                  <div className="w-6 h-0.5 rounded" style={{ backgroundColor: color }} />
                  <span className="text-[10px] text-slate-500">{kind}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
