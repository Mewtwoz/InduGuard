import { NavLink } from 'react-router-dom'
import clsx from 'clsx'
import {
  LayoutDashboard, Upload, GitBranch, BrainCircuit,
  Network, BarChart3, ShieldAlert, FlaskConical, Settings,
} from 'lucide-react'

const nav = [
  { to: '/',           icon: LayoutDashboard, label: 'Dashboard'          },
  { to: '/analyse',    icon: Upload,          label: 'Binary Analysis'     },
  { to: '/cpg',        icon: GitBranch,       label: 'CPG Viewer'         },
  { to: '/semantic',   icon: BrainCircuit,    label: 'Semantic Lifting'    },
  { to: '/ssckg',      icon: Network,         label: 'SSCKG Explorer'     },
  { to: '/risk',       icon: BarChart3,       label: 'Risk Analysis'       },
  { to: '/apt',        icon: ShieldAlert,     label: 'APT Detection'       },
  { to: '/testbed',    icon: FlaskConical,    label: 'Test Platform'       },
]

export function Sidebar() {
  return (
    <aside className="fixed left-0 top-0 h-full w-56 bg-slate-900 border-r border-slate-800 flex flex-col z-20">
      {/* Logo */}
      <div className="px-5 py-5 border-b border-slate-800">
        <div className="flex items-center gap-2.5">
          <div className="w-7 h-7 rounded-lg bg-brand-600 flex items-center justify-center">
            <ShieldAlert size={15} className="text-white" />
          </div>
          <div>
            <p className="text-sm font-semibold text-slate-100 leading-none">VulDetectPro</p>
            <p className="text-[10px] text-slate-500 mt-0.5">SCAA v0.1.0</p>
          </div>
        </div>
      </div>

      {/* Nav */}
      <nav className="flex-1 px-3 py-4 space-y-0.5 overflow-y-auto">
        <p className="section-title px-2">Pipeline</p>
        {nav.slice(0, 2).map(item => <NavItem key={item.to} {...item} />)}
        <p className="section-title px-2 mt-5">Modules</p>
        {nav.slice(2, 7).map(item => <NavItem key={item.to} {...item} />)}
        <p className="section-title px-2 mt-5">Evaluation</p>
        {nav.slice(7).map(item => <NavItem key={item.to} {...item} />)}
      </nav>

      {/* Footer */}
      <div className="px-3 py-3 border-t border-slate-800">
        <NavItem to="/settings" icon={Settings} label="Settings" />
        <p className="text-[10px] text-slate-600 px-2 mt-2">
          Backend: <span className="text-green-500">●</span> localhost:8000
        </p>
      </div>
    </aside>
  )
}

function NavItem({ to, icon: Icon, label }: { to: string; icon: React.ElementType; label: string }) {
  return (
    <NavLink
      to={to}
      end={to === '/'}
      className={({ isActive }) =>
        clsx(
          'flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm transition-colors',
          isActive
            ? 'bg-brand-600/20 text-brand-400 font-medium'
            : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800',
        )
      }
    >
      <Icon size={15} />
      {label}
    </NavLink>
  )
}
