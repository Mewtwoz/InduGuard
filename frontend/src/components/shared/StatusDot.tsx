import clsx from 'clsx'

type Status = 'pending' | 'running' | 'done' | 'error' | 'online' | 'offline' | 'under-test'

interface Props { status: Status; label?: string }

const colors: Record<Status, string> = {
  pending:    'bg-slate-500',
  running:    'bg-brand-500 stage-running',
  done:       'bg-green-500',
  error:      'bg-red-500',
  online:     'bg-green-500',
  offline:    'bg-slate-600',
  'under-test': 'bg-amber-400 stage-running',
}

export function StatusDot({ status, label }: Props) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className={clsx('w-2 h-2 rounded-full inline-block', colors[status])} />
      {label && <span className="text-xs text-slate-400">{label}</span>}
    </span>
  )
}
