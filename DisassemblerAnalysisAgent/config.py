"""
Configuration for Disassembler Analysis Agent
"""
import os
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Dict, Optional

# Base directories
BASE_DIR = Path(__file__).parent
PROJECT_ROOT = BASE_DIR.parent

# Dataset paths
DEFAULT_DATASET_PATHS = [
    PROJECT_ROOT / "testDisassembly" / "WildDataset",
    PROJECT_ROOT / "testDisassembly" / "OpenDataset",
]

# Disassembler names
DISASSEMBLERS = ["Objdump", "Ghidra", "BinaryNinja", "IDA", "Tady", "Disa"]

# Output directories
OUTPUT_DIR = BASE_DIR / "output"
REPORTS_DIR = OUTPUT_DIR / "reports"
VISUALIZATION_DIR = OUTPUT_DIR / "visualizations"


@dataclass
class AnalysisConfig:
    """Configuration for analysis"""
    # Minimum confidence threshold for pattern detection
    confidence_threshold: float = 0.8

    # Minimum support for pattern mining
    min_support: int = 10

    # Enable LLM-based analysis
    use_llm: bool = False

    # LLM model to use
    llm_model: str = "claude-sonnet-4-6"

    # Pairwise comparison pairs to analyze
    comparison_pairs: List[tuple] = field(default_factory=lambda: [
        ("IDA", "Objdump"),
        ("IDA", "Ghidra"),
        ("IDA", "BinaryNinja"),
        ("IDA", "Tady"),
        ("IDA", "Disa"),
        ("Objdump", "Ghidra"),
        ("Objdump", "BinaryNinja"),
        ("Tady", "Disa"),
    ])

    # Patterns to detect
    detect_patterns: List[str] = field(default_factory=lambda: [
        "inline_data",
        "jump_table",
        "nop_sled",
        "alignment",
        "xmm_instructions",
        "never_seen_instructions",
        "code_vs_data_disagreement",
    ])


@dataclass
class DatasetConfig:
    """Configuration for a dataset"""
    name: str
    path: Path
    final_range_path: Optional[Path] = None
    final_compare_path: Optional[Path] = None
    final_statistic_path: Optional[Path] = None

    def __post_init__(self):
        if self.path.exists():
            if self.final_range_path is None:
                self.final_range_path = self.path / "Final_Range"
            if self.final_compare_path is None:
                self.final_compare_path = self.path / "Final_Compare"
            if self.final_statistic_path is None:
                self.final_statistic_path = self.path / "Final_Statistic"


def get_dataset_configs() -> List[DatasetConfig]:
    """Get all available dataset configurations"""
    configs = []
    for path in DEFAULT_DATASET_PATHS:
        if path.exists():
            configs.append(DatasetConfig(name=path.name, path=path))
    return configs


# Ensure output directories exist
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
VISUALIZATION_DIR.mkdir(parents=True, exist_ok=True)
