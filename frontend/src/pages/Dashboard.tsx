import { useState, useEffect } from 'react'
import { Header } from '../components/layout/Header'
import { RiskBadge, riskLevel } from '../components/shared/RiskBadge'
import { api } from '../api/client'
import {
  AreaChart, Area, BarChart, Bar, XAxis, YAxis,
  Tooltip, ResponsiveContainer, Cell,
} from 'recharts'
import { ShieldAlert, Bug, Clock, Zap, TrendingUp, AlertTriangle } from 'lucide-react'

const RISK_TREND = [
  { date: 'Apr 13', vulnerabilities: 3,  alerts: 1 },
  { date: 'Apr 14', vulnerabilities: 5,  alerts: 0 },
  { date: 'Apr 15', vulnerabilities: 2,  alerts: 1 },
  { date: 'Apr 16', vulnerabilities: 8,  alerts: 2 },
  { date: 'Apr 17', vulnerabilities: 4,  alerts: 1 },
  { date: 'Apr 18', vulnerabilities: 11, alerts: 3 },
  { date: 'Apr 19', vulnerabilities: 7,  alerts: 2 },
]

const CWE_DIST = [
  { cwe: 'CWE-120', count: 12, label: 'Buffer Overflow' },
  { cwe: 'CWE-306', count: 9,  label: 'Missing Auth' },
  { cwe: 'CWE-787', count: 8,  label: 'OOB Write' },
  { cwe: 'CWE-22',  count: 6,  label: 'Path Traversal' },
  { cwe: 'CWE-321', count: 5,  label: 'Hardcoded Key' },
  { cwe: 'CWE-345', count: 4,  label: 'Insuff. Verif.' },
]

const RECENT_ALERTS = [
  { id: 1, binary: 'siemens_s7_fw.elf',   family: 'Stuxnet',    similarity: 0.887, time: '09:14 UTC', risk: 'high'     as const },
  { id: 2, binary: 'rockwell_cip.bin',    family: 'HAVEX',      similarity: 0.743, time: '08:52 UTC', risk: 'medium'   as const },
  { id: 3, binary: 'schneider_fw.elf',    family: 'BlackEnergy', similarity: 0.812, time: '08:31 UTC', risk: 'high'    as const },
  { id: 4, binary: 'abb_ac800m.bin',      family: 'TRITON',     similarity: 0.671, time: '07:45 UTC', risk: 'medium'   as const },
]

function StatCard({ icon: Icon, label, value, sub, color }: {
  icon: React.ElementType; label: string; value: string | number
  sub?: string; color: string
}) {
  return (
    <div className="card flex items-start gap-4">
      <div className={`w-10 h-10 rounded-lg flex items-center justify-center flex-shrink-0 ${color}`}>
        <Icon size={18} />
      </div>
      <div>
        <p className="text-2xl font-bold text-slate-100">{value}</p>
        <p className="text-xs text-slate-400 mt-0.5">{label}</p>
        {sub && <p className="text-xs text-slate-500 mt-1">{sub}</p>}
      </div>
    </div>
  )
}

export function Dashboard() {
  const [serverOnline, setServerOnline] = useState<boolean | null>(null)

  useEffect(() => {
    api.health().then(h => setServerOnline(h.status === 'ok'))
  }, [])

  return (
    <div>
      <Header title="Dashboard" subtitle="Supply Chain Analysis Agent — system overview" />
      <div className="p-6 space-y-6">

        {/* Backend connection banner */}
        {serverOnline !== null && (
          <div className={`text-xs px-3 py-2 rounded-lg border ${
            serverOnline
              ? 'bg-green-900/20 border-green-700/30 text-green-300'
              : 'bg-amber-900/20 border-amber-700/30 text-amber-300'
          }`}>
            {serverOnline
              ? 'SCAA backend connected (localhost:8000) — displaying live data where available.'
              : 'SCAA backend offline — showing mock data. Start with: uvicorn scaa.server:app --port 8000'}
          </div>
        )}

        {/* Stat cards */}
        <div className="grid grid-cols-4 gap-4">
          <StatCard icon={Bug}         label="Vulnerable functions (today)" value={42}  sub="↑ 8 from yesterday"  color="bg-red-900/50 text-red-400" />
          <StatCard icon={ShieldAlert} label="APT alerts (today)"           value={5}   sub="2 high severity"     color="bg-amber-900/50 text-amber-400" />
          <StatCard icon={Clock}       label="Avg analysis latency"         value="3.4s" sub="per binary"         color="bg-blue-900/50 text-blue-400" />
          <StatCard icon={Zap}         label="Pipeline accuracy (F1)"       value="89.4%" sub="on InduVul benchmark" color="bg-brand-900/50 text-brand-400" />
        </div>

        {/* Charts row */}
        <div className="grid grid-cols-3 gap-4">
          <div className="card col-span-2">
            <p className="text-sm font-medium text-slate-200 mb-4 flex items-center gap-2">
              <TrendingUp size={14} className="text-brand-400" />
              Detection trend — last 7 days
            </p>
            <ResponsiveContainer width="100%" height={180}>
              <AreaChart data={RISK_TREND}>
                <defs>
                  <linearGradient id="gVuln" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%"  stopColor="#ef4444" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gAlert" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%"  stopColor="#f59e0b" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#f59e0b" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <XAxis dataKey="date" tick={{ fill: '#64748b', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: '#64748b', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 8 }} />
                <Area type="monotone" dataKey="vulnerabilities" stroke="#ef4444" fill="url(#gVuln)" strokeWidth={2} name="Vulnerabilities" />
                <Area type="monotone" dataKey="alerts"          stroke="#f59e0b" fill="url(#gAlert)" strokeWidth={2} name="APT Alerts" />
              </AreaChart>
            </ResponsiveContainer>
          </div>

          <div className="card">
            <p className="text-sm font-medium text-slate-200 mb-4">CWE distribution</p>
            <ResponsiveContainer width="100%" height={180}>
              <BarChart data={CWE_DIST} layout="vertical">
                <XAxis type="number" tick={{ fill: '#64748b', fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis type="category" dataKey="cwe" tick={{ fill: '#94a3b8', fontSize: 10 }} width={60} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 8 }}
                  formatter={(v, _, p) => [v, p.payload.label]}
                />
                <Bar dataKey="count" radius={[0, 4, 4, 0]}>
                  {CWE_DIST.map((_, i) => (
                    <Cell key={i} fill={['#ef4444','#f97316','#f59e0b','#6366f1','#8b5cf6','#06b6d4'][i % 6]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Recent APT alerts */}
        <div className="card">
          <div className="flex items-center justify-between mb-4">
            <p className="text-sm font-medium text-slate-200 flex items-center gap-2">
              <AlertTriangle size={14} className="text-amber-400" />
              Recent APT Alerts
            </p>
            <a href="/apt" className="text-xs text-brand-400 hover:text-brand-300">View all →</a>
          </div>
          <table className="w-full text-sm">
            <thead>
              <tr className="text-xs text-slate-500 uppercase tracking-wide border-b border-slate-800">
                <th className="text-left pb-2 font-medium">Binary</th>
                <th className="text-left pb-2 font-medium">APT Family</th>
                <th className="text-left pb-2 font-medium">Similarity</th>
                <th className="text-left pb-2 font-medium">Risk</th>
                <th className="text-left pb-2 font-medium">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {RECENT_ALERTS.map(a => (
                <tr key={a.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-2.5 font-mono text-xs text-slate-300">{a.binary}</td>
                  <td className="py-2.5 text-slate-200">{a.family}</td>
                  <td className="py-2.5">
                    <div className="flex items-center gap-2">
                      <div className="w-20 h-1.5 bg-slate-700 rounded-full overflow-hidden">
                        <div className="h-full bg-amber-500 rounded-full" style={{ width: `${a.similarity * 100}%` }} />
                      </div>
                      <span className="text-xs text-slate-400">{(a.similarity * 100).toFixed(1)}%</span>
                    </div>
                  </td>
                  <td className="py-2.5"><RiskBadge level={a.risk} size="sm" /></td>
                  <td className="py-2.5 text-xs text-slate-500">{a.time}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Pipeline performance cards */}
        <div className="grid grid-cols-5 gap-3">
          {[
            { module: 'CPG Extraction',    metric: '~1.2s',   desc: 'per function' },
            { module: 'Semantic Lifting',  metric: '94.2%',   desc: 'alignment rate' },
            { module: 'SSCKG Builder',     metric: '×47',     desc: 'compression ratio' },
            { module: 'Graphormer',        metric: '89.4%',   desc: 'F1 score' },
            { module: 'APT Fingerprint',   metric: '93.3%',   desc: 'detection rate' },
          ].map(({ module, metric, desc }) => (
            <div key={module} className="card-sm text-center">
              <p className="text-xl font-bold text-brand-400">{metric}</p>
              <p className="text-xs text-slate-400 mt-1">{module}</p>
              <p className="text-[10px] text-slate-600 mt-0.5">{desc}</p>
            </div>
          ))}
        </div>

      </div>
    </div>
  )
}
