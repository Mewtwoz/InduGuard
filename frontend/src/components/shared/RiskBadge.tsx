import type { RiskLevel } from '../../types'
import clsx from 'clsx'

interface Props {
  level: RiskLevel
  score?: number
  size?: 'sm' | 'md'
}

const labels: Record<RiskLevel, string> = {
  low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical',
}

export function RiskBadge({ level, score, size = 'md' }: Props) {
  return (
    <span className={clsx(
      'inline-flex items-center gap-1 rounded-full font-medium',
      size === 'sm' ? 'px-2 py-0.5 text-xs' : 'px-2.5 py-1 text-xs',
      `badge-risk-${level}`,
    )}>
      <span className={clsx(
        'w-1.5 h-1.5 rounded-full',
        level === 'low'      && 'bg-green-400',
        level === 'medium'   && 'bg-amber-400',
        level === 'high'     && 'bg-red-400',
        level === 'critical' && 'bg-red-300',
      )} />
      {labels[level]}
      {score !== undefined && <span className="opacity-70">·{(score * 100).toFixed(0)}%</span>}
    </span>
  )
}

export function riskLevel(score: number): RiskLevel {
  if (score >= 0.85) return 'critical'
  if (score >= 0.65) return 'high'
  if (score >= 0.40) return 'medium'
  return 'low'
}
