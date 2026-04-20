// ── Domain types ─────────────────────────────────────────────────────────────

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical'
export type PipelineStage = 'cpg' | 'semantic' | 'ssckg' | 'graphormer' | 'apt'
export type StageStatus = 'pending' | 'running' | 'done' | 'error'
export type Verdict = 'SAT' | 'UNSAT' | 'SKIP'

// ── CPG types ─────────────────────────────────────────────────────────────────

export interface CPGNode {
  id: number
  label: string
  code: string
  opcode?: string
  line: number
  x?: number
  y?: number
}

export interface CPGEdge {
  src: number
  dst: number
  kind: 'AST' | 'CFG' | 'PDG' | 'CDG' | 'CALL'
  label?: string
}

export interface CPGraph {
  binaryPath: string
  functionName: string
  nodes: CPGNode[]
  edges: CPGEdge[]
}

// ── Semantic Lifting types ────────────────────────────────────────────────────

export interface DomainNode {
  id: string
  tier: 0 | 1 | 2 | 3
  parent: string | null
  cwe?: string[]
}

export interface BlockAnnotation {
  blockId: number
  label: string
  tier: number
  confidence: number
  rationale: string
  verdict: Verdict
}

export interface AnnotatedFunction {
  binaryPath: string
  functionName: string
  verifiedBlocks: BlockAnnotation[]
  rejectedBlocks: BlockAnnotation[]
  evr: number
}

// ── SSCKG types ───────────────────────────────────────────────────────────────

export interface SSCKGEntity {
  id: string
  name: string
  behaviorLabel: string
  tier: number
  description: string
  inherentRisk: number
  compositeRisk: number
  cveMatches: string[]
  x?: number
  y?: number
}

export interface SSCKGRelation {
  src: string
  dst: string
  type: 'calls' | 'depends_on' | 'imports' | 'reads_from' | 'writes_to' | 'taints' | 'reaches' | 'vulnerable_to'
  weight: number
  evidence?: string
}

export interface SSCKGraph {
  binaryPath: string
  entities: SSCKGEntity[]
  relations: SSCKGRelation[]
}

// ── Risk analysis types ───────────────────────────────────────────────────────

export interface RiskResult {
  entityId: string
  entityName: string
  inherentRisk: number
  compositeRisk: number
  label: string
  cveMatches: string[]
}

export interface GraphormerOutput {
  binaryPath: string
  functionName: string
  isVulnerable: boolean
  graphRisk: number
  topEntities: RiskResult[]
  nodeEmbeddingDim: number
  latencyMs: number
}

// ── APT types ─────────────────────────────────────────────────────────────────

export interface APTFingerprint {
  aptId: string
  family: string
  description: string
  entityCount: number
  hasEmbeddings: boolean
  mitreTechniques: string[]
  cve: string[]
}

export interface APTAlert {
  binaryPath: string
  aptId: string
  family: string
  severity: RiskLevel
  similarity: number
  tauApt: number
  timestamp: string
}

export interface SimilarityResult {
  aptId: string
  family: string
  similarity: number
  numAptEntities: number
}

// ── Pipeline types ────────────────────────────────────────────────────────────

export interface PipelineStageState {
  stage: PipelineStage
  label: string
  status: StageStatus
  latencyMs?: number
  outputSummary?: string
}

export interface PipelineRun {
  runId: string
  binaryPath: string
  startTime: string
  endTime?: string
  stages: PipelineStageState[]
  result?: PipelineResult
  error?: string
}

export interface PipelineResult {
  binaryPath: string
  functionsAnalysed: number
  vulnerableFunctions: number
  maxRisk: number
  aptAlerts: number
  totalLatencyMs: number
}

// ── Test Platform types ───────────────────────────────────────────────────────

export interface CVETestCase {
  cveId: string
  family: string
  category: 'Protocol Fuzzing' | 'Auth & Crypto' | 'SCADA/HMI' | 'APT'
  vendor: string
  cwe: string
  severity: RiskLevel
  status: 'pending' | 'running' | 'detected' | 'partial' | 'missed'
  detectionScore?: number
  latencyMs?: number
}

export interface TestbedNode {
  id: string
  label: string
  type: 'attacker' | 'gateway' | 'hmi' | 'plc' | 'historian' | 'switch'
  ip: string
  status: 'online' | 'offline' | 'under-test'
  x: number
  y: number
}

export interface TestbedLink {
  src: string
  dst: string
  protocol: string
}
