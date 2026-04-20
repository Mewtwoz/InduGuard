/**
 * Rich mock data — mirrors the paper's experimental results for demo mode.
 */
import type {
  CPGraph, AnnotatedFunction, SSCKGraph, GraphormerOutput,
  APTFingerprint, APTAlert, PipelineResult, CVETestCase,
} from '../types'

export const MOCK = {
  functionList: [
    'modbus_handler', 'cip_parse', 's7comm_recv',
    'firmware_update', 'auth_check', 'coil_write_req',
  ],

  pipelineResult: {
    binaryPath: 'siemens_s7_fw.elf',
    functionsAnalysed: 42,
    vulnerableFunctions: 7,
    maxRisk: 0.91,
    aptAlerts: 2,
    totalLatencyMs: 3420,
  } satisfies PipelineResult,

  cpg: {
    binaryPath: 'siemens_s7_fw.elf',
    functionName: 's7comm_recv',
    nodes: [
      { id: 0, label: 'METHOD',     code: 's7comm_recv(char *buf, int len)', line: 1 },
      { id: 1, label: 'CALL',       code: 'recv(sock, buf, 512, 0)',         line: 8 },
      { id: 2, label: 'IDENTIFIER', code: 'len',                             line: 10 },
      { id: 3, label: 'CALL',       code: 'memcpy(dst, buf, len)',           line: 12 },
      { id: 4, label: 'CALL',       code: 's7_parse_header(buf)',            line: 15 },
      { id: 5, label: 'CALL',       code: 'coil_write(plc_addr, val)',       line: 21 },
      { id: 6, label: 'RETURN',     code: 'return status;',                  line: 30 },
    ],
    edges: [
      { src: 0, dst: 1, kind: 'CFG' },
      { src: 1, dst: 2, kind: 'PDG', label: 'buf' },
      { src: 2, dst: 3, kind: 'PDG', label: 'len' },
      { src: 1, dst: 3, kind: 'PDG', label: 'buf' },
      { src: 3, dst: 4, kind: 'CFG' },
      { src: 4, dst: 5, kind: 'CFG' },
      { src: 5, dst: 6, kind: 'CFG' },
      { src: 0, dst: 4, kind: 'AST' },
    ],
  } satisfies CPGraph,

  domainStats: {
    tier1Count: 5, tier2Count: 27, tier3Count: 43,
    alignmentRate: 0.942, evr: 0.058,
    topViolatedLabels: ['Overflow_Buffer_Copy', 'Unauthenticated_Coil_Write'],
  },

  annotated: {
    binaryPath: 'siemens_s7_fw.elf',
    functionName: 's7comm_recv',
    verifiedBlocks: [
      { blockId: 0, label: 'Socket_Init',              tier: 2, confidence: 0.92, rationale: 'recv() syscall on network socket', verdict: 'SAT' },
      { blockId: 1, label: 'Unbounded_Protocol_Parse', tier: 3, confidence: 0.88, rationale: 'S7 PDU parsed without length check', verdict: 'SAT' },
      { blockId: 2, label: 'Overflow_Buffer_Copy',     tier: 3, confidence: 0.94, rationale: 'memcpy with externally-controlled len', verdict: 'SAT' },
      { blockId: 3, label: 'Unauthenticated_Coil_Write', tier: 3, confidence: 0.87, rationale: 'coil_write called without auth check', verdict: 'SAT' },
      { blockId: 4, label: 'Register_Read',            tier: 2, confidence: 0.79, rationale: 'PLC register read operation', verdict: 'SKIP' },
    ],
    rejectedBlocks: [
      { blockId: 5, label: 'Rogue_DMA_Transfer', tier: 3, confidence: 0.41, rationale: 'Hallucinated DMA path not in PDG', verdict: 'UNSAT' },
    ],
    evr: 0.167,
  } satisfies AnnotatedFunction,

  ssckg: {
    binaryPath: 'siemens_s7_fw.elf',
    entities: [
      { id: 'e0', name: 'S7Comm_Recv_Socket',    behaviorLabel: 'Socket_Init',              tier: 2, description: 'Network socket receive entry point', inherentRisk: 0.31, compositeRisk: 0.58, cveMatches: [] },
      { id: 'e1', name: 'PDU_Parse_Handler',      behaviorLabel: 'Unbounded_Protocol_Parse', tier: 3, description: 'S7comm PDU parser without bounds check', inherentRisk: 0.82, compositeRisk: 0.89, cveMatches: ['CVE-2019-6833'] },
      { id: 'e2', name: 'Buffer_Copy_Block',      behaviorLabel: 'Overflow_Buffer_Copy',     tier: 3, description: 'memcpy with attacker-controlled size', inherentRisk: 0.91, compositeRisk: 0.94, cveMatches: ['CVE-2021-27478'] },
      { id: 'e3', name: 'PLC_Coil_Writer',        behaviorLabel: 'Unauthenticated_Coil_Write', tier: 3, description: 'Direct coil write without authentication', inherentRisk: 0.88, compositeRisk: 0.91, cveMatches: ['CVE-2021-22681'] },
      { id: 'e4', name: 'Register_Read_Cluster',  behaviorLabel: 'Register_Read',            tier: 2, description: 'PLC register read (benign)', inherentRisk: 0.12, compositeRisk: 0.28, cveMatches: [] },
    ],
    relations: [
      { src: 'e0', dst: 'e1', type: 'taints',      weight: 1.0, evidence: 'data-flow-taint' },
      { src: 'e1', dst: 'e2', type: 'taints',      weight: 1.0, evidence: 'PDU→memcpy taint' },
      { src: 'e2', dst: 'e3', type: 'reaches',     weight: 0.9, evidence: 'buf→coil_write' },
      { src: 'e0', dst: 'e4', type: 'calls',       weight: 0.3 },
      { src: 'e3', dst: 'e3', type: 'vulnerable_to', weight: 1.0, evidence: 'CVE-2021-22681' },
    ],
  } satisfies SSCKGraph,

  graphormerOutput: {
    binaryPath: 'siemens_s7_fw.elf',
    functionName: 's7comm_recv',
    isVulnerable: true,
    graphRisk: 0.912,
    nodeEmbeddingDim: 256,
    latencyMs: 87,
    topEntities: [
      { entityId: 'e2', entityName: 'Buffer_Copy_Block',    inherentRisk: 0.91, compositeRisk: 0.94, label: 'Overflow_Buffer_Copy',     cveMatches: ['CVE-2021-27478'] },
      { entityId: 'e3', entityName: 'PLC_Coil_Writer',      inherentRisk: 0.88, compositeRisk: 0.91, label: 'Unauthenticated_Coil_Write', cveMatches: ['CVE-2021-22681'] },
      { entityId: 'e1', entityName: 'PDU_Parse_Handler',    inherentRisk: 0.82, compositeRisk: 0.89, label: 'Unbounded_Protocol_Parse', cveMatches: ['CVE-2019-6833'] },
      { entityId: 'e0', entityName: 'S7Comm_Recv_Socket',   inherentRisk: 0.31, compositeRisk: 0.58, label: 'Socket_Init',              cveMatches: [] },
      { entityId: 'e4', entityName: 'Register_Read_Cluster',inherentRisk: 0.12, compositeRisk: 0.28, label: 'Register_Read',            cveMatches: [] },
    ],
  } satisfies GraphormerOutput,

  fingerprints: [
    { aptId: 'stuxnet_s7comm',    family: 'Stuxnet',      description: 'DLL injection → rogue s7comm packets', entityCount: 4, hasEmbeddings: true,  mitreTechniques: ['T0821','T0831'], cve: ['CVE-2010-2772'] },
    { aptId: 'triton_safetybypass', family: 'TRITON',    description: 'TriStation safety bypass', entityCount: 3, hasEmbeddings: true,  mitreTechniques: ['T0857','T0858'], cve: ['CVE-2019-6829'] },
    { aptId: 'havex_opc_scan',    family: 'HAVEX',        description: 'OPC server enumeration + exfil', entityCount: 4, hasEmbeddings: true,  mitreTechniques: ['T0846','T0882'], cve: [] },
    { aptId: 'blackenergy_modbus',family: 'BlackEnergy',  description: 'Modbus poll + path traversal', entityCount: 3, hasEmbeddings: false, mitreTechniques: ['T0861'], cve: ['CVE-2014-0751'] },
  ] satisfies APTFingerprint[],

  aptAlerts: [
    { binaryPath: 'siemens_s7_fw.elf', aptId: 'stuxnet_s7comm', family: 'Stuxnet', severity: 'high',   similarity: 0.887, tauApt: 0.72, timestamp: '2026-04-19T09:14:02Z' },
    { binaryPath: 'siemens_s7_fw.elf', aptId: 'havex_opc_scan', family: 'HAVEX',   severity: 'medium', similarity: 0.743, tauApt: 0.72, timestamp: '2026-04-19T09:14:04Z' },
  ] satisfies APTAlert[],

  cveTestCases: [
    { cveId: 'CVE-2021-27478', family: 'Rockwell CIP',        category: 'Protocol Fuzzing', vendor: 'Rockwell',  cwe: 'CWE-121', severity: 'high',   status: 'detected', detectionScore: 0.91, latencyMs: 310 },
    { cveId: 'CVE-2019-6833',  family: 'Schneider VxWorks',   category: 'Protocol Fuzzing', vendor: 'Schneider', cwe: 'CWE-787', severity: 'high',   status: 'detected', detectionScore: 0.88, latencyMs: 290 },
    { cveId: 'CVE-2020-5595',  family: 'Mitsubishi MELSEC',   category: 'Protocol Fuzzing', vendor: 'Mitsubishi',cwe: 'CWE-20',  severity: 'medium', status: 'detected', detectionScore: 0.79, latencyMs: 270 },
    { cveId: 'CVE-2021-22277', family: 'ABB AC800M',          category: 'Protocol Fuzzing', vendor: 'ABB',       cwe: 'CWE-400', severity: 'medium', status: 'detected', detectionScore: 0.83, latencyMs: 255 },
    { cveId: 'CVE-2021-22681', family: 'Siemens S7-1200',     category: 'Auth & Crypto',    vendor: 'Siemens',   cwe: 'CWE-321', severity: 'high',   status: 'detected', detectionScore: 0.94, latencyMs: 320 },
    { cveId: 'CVE-2020-12038', family: 'Rockwell Studio5000', category: 'Auth & Crypto',    vendor: 'Rockwell',  cwe: 'CWE-287', severity: 'medium', status: 'detected', detectionScore: 0.86, latencyMs: 285 },
    { cveId: 'CVE-2020-8476',  family: 'ABB AC500',           category: 'Auth & Crypto',    vendor: 'ABB',       cwe: 'CWE-798', severity: 'high',   status: 'detected', detectionScore: 0.89, latencyMs: 295 },
    { cveId: 'CVE-2023-27396', family: 'Omron CJ2M',          category: 'Auth & Crypto',    vendor: 'Omron',     cwe: 'CWE-306', severity: 'high',   status: 'detected', detectionScore: 0.85, latencyMs: 310 },
    { cveId: 'CVE-2015-5374',  family: 'Siemens WinCC',       category: 'SCADA/HMI',        vendor: 'Siemens',   cwe: 'CWE-119', severity: 'high',   status: 'detected', detectionScore: 0.90, latencyMs: 340 },
    { cveId: 'CVE-2023-2573',  family: 'AVEVA InTouch',       category: 'SCADA/HMI',        vendor: 'AVEVA',     cwe: 'CWE-287', severity: 'high',   status: 'detected', detectionScore: 0.87, latencyMs: 300 },
    { cveId: 'CVE-2019-6503',  family: 'GE CIMPLICITY',       category: 'SCADA/HMI',        vendor: 'GE',        cwe: 'CWE-22',  severity: 'medium', status: 'detected', detectionScore: 0.82, latencyMs: 275 },
    { cveId: 'CVE-2021-38397', family: 'Honeywell Experion',  category: 'SCADA/HMI',        vendor: 'Honeywell', cwe: 'CWE-78',  severity: 'high',   status: 'detected', detectionScore: 0.88, latencyMs: 315 },
    { cveId: 'CVE-2010-2772',  family: 'Stuxnet Step7',       category: 'APT',              vendor: 'Siemens',   cwe: 'CWE-798', severity: 'critical',status: 'detected',detectionScore: 0.94, latencyMs: 290 },
    { cveId: 'CVE-2019-6829',  family: 'TRITON TriStation',   category: 'APT',              vendor: 'Schneider', cwe: 'CWE-345', severity: 'critical',status: 'partial', detectionScore: 0.74, latencyMs: 380 },
    { cveId: 'CVE-2014-0751',  family: 'BlackEnergy CIMP',    category: 'APT',              vendor: 'GE',        cwe: 'CWE-22',  severity: 'high',   status: 'detected', detectionScore: 0.91, latencyMs: 305 },
  ] satisfies CVETestCase[],
}
