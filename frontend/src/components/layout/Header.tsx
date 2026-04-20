import { Bell, HelpCircle } from 'lucide-react'
import { StatusDot } from '../shared/StatusDot'

interface Props {
  title: string
  subtitle?: string
}

export function Header({ title, subtitle }: Props) {
  return (
    <header className="h-14 border-b border-slate-800 flex items-center justify-between px-6 bg-slate-950/80 backdrop-blur sticky top-0 z-10">
      <div>
        <h1 className="text-sm font-semibold text-slate-100">{title}</h1>
        {subtitle && <p className="text-xs text-slate-500">{subtitle}</p>}
      </div>
      <div className="flex items-center gap-4">
        <StatusDot status="online" label="Joern CPG Server" />
        <StatusDot status="online" label="Qwen3 Agent" />
        <div className="flex items-center gap-1">
          <button className="btn-ghost p-1.5 rounded-lg">
            <Bell size={15} />
          </button>
          <button className="btn-ghost p-1.5 rounded-lg">
            <HelpCircle size={15} />
          </button>
        </div>
      </div>
    </header>
  )
}
