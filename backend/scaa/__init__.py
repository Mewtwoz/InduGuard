"""
SCAA — Supply Chain Analysis Agent
===================================
Neuro-symbolic ICS vulnerability detection pipeline.

Pipeline stages
---------------
1. CPG Extraction     scaa.cpg
2. Semantic Lifting   scaa.semantic
3. SSCKG Construction scaa.ssckg
4. Risk Reasoning     scaa.graphormer
5. APT Fingerprinting scaa.apt

End-to-end entrypoint: scaa.pipeline.SCAAPipeline
"""

__version__ = "0.1.0"

from .pipeline import SCAAPipeline, PipelineResult

__all__ = ["SCAAPipeline", "PipelineResult"]
