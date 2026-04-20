from setuptools import setup, find_packages

setup(
    name="vuldetectpro",
    version="0.1.0",
    description="Supply Chain Analysis Agent (SCAA) — neuro-symbolic ICS vulnerability detection",
    packages=find_packages(where=".", include=["scaa*"]),
    python_requires=">=3.11",
    install_requires=[
        "torch>=2.2.0",
        "torch-geometric>=2.5.0",
        "networkx>=3.2",
        "numpy>=1.26",
        "transformers>=4.41.0",
        "peft>=0.11.0",
        "sentence-transformers>=2.7.0",
        "scikit-learn>=1.4.0",
        "pydantic>=2.6.0",
        "pyyaml>=6.0.1",
        "requests>=2.31.0",
        "tqdm>=4.66.0",
    ],
    entry_points={
        "console_scripts": [
            "scaa-run=scripts.run_pipeline:main",
            "scaa-eval=scripts.evaluate:main",
            "scaa-build-ssckg=scripts.build_ssckg:main",
            "scaa-serve=scaa.server:app",
        ]
    },
)
