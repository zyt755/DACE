"""
Statistics Analysis Agent

Analyzes statistical data from disassembler comparisons
"""
import pandas as pd
import numpy as np
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from collections import defaultdict
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))
from agents.base_agent import BaseAgent, AgentResult
from data_loaders.data_loader import DisassemblerDataLoader, MultiDatasetLoader
from config import AnalysisConfig


class StatisticsAgent(BaseAgent):
    """
    Agent for statistical analysis of disassembler comparison data

    Capabilities:
    - Compute per-binary accuracy metrics
    - Aggregate statistics across datasets
    - Pairwise disassembler comparison
    - Identify best/worst performing disassemblers
    - Support both Final_Range and Final_Range_agent formats
    """

    def __init__(self, config: Optional[Dict] = None, use_agent_output: bool = False):
        super().__init__("StatisticsAgent", config)
        self.config = AnalysisConfig()
        self.use_agent_output = use_agent_output

    def analyze(self, data: Any) -> AgentResult:
        """
        Perform statistical analysis

        Args:
            data: Can be one of:
                - DisassemblerDataLoader instance
                - MultiDatasetLoader instance
                - pandas DataFrame with range data
                - dict with pre-loaded data

        Returns:
            AgentResult with statistical analysis
        """
        self.start()

        try:
            # Handle different input types
            if isinstance(data, DisassemblerDataLoader):
                results = self._analyze_single_dataset(data)
            elif isinstance(data, MultiDatasetLoader):
                results = self._analyze_multiple_datasets(data)
            elif isinstance(data, pd.DataFrame):
                results = self._analyze_dataframe(data)
            elif isinstance(data, dict):
                results = self._analyze_dict(data)
            else:
                return self.create_result(
                    success=False,
                    errors=[f"Unsupported data type: {type(data)}"]
                )

            self.finish()
            return self.create_result(
                success=True,
                data=results,
                metadata={
                    'execution_time': self.get_execution_time(),
                    'analysis_type': 'statistics'
                }
            )

        except Exception as e:
            self.finish()
            return self.create_result(
                success=False,
                errors=[str(e)]
            )

    def _analyze_single_dataset(self, loader: DisassemblerDataLoader) -> Dict:
        """Analyze a single dataset"""
        results = {
            'dataset_name': loader.dataset_path.name,
            'summary': {},
            'per_binary': {},
            'aggregate': {},
            'disassembler_stats': {}
        }

        # Load statistics - use Final_Range_agent data if use_agent_output is True
        if self.use_agent_output:
            # Generate statistics from Final_Range_agent/Compare_*.txt files
            stats = loader.generate_statistics_from_compare_agent()
        else:
            # Load from Final_Statistic folder
            stats = loader.load_statistics()

        range_data = loader.load_range_data()

        # Per-binary statistics
        for binary_name, stat_entry in stats.items():
            results['per_binary'][binary_name] = stat_entry.metrics

        # Aggregate statistics
        if stats:
            all_metrics = defaultdict(list)
            for stat_entry in stats.values():
                for metric, value in stat_entry.metrics.items():
                    all_metrics[metric].append(value)

            results['aggregate'] = {
                metric: {
                    'mean': np.mean(values),
                    'std': np.std(values),
                    'min': np.min(values),
                    'max': np.max(values),
                    'median': np.median(values)
                }
                for metric, values in all_metrics.items()
            }

        # Disassembler-specific analysis from range data
        # Support both old and new data loaders
        try:
            df = loader.get_range_dataframe()
            results['disassembler_stats'] = self._compute_disassembler_stats(df)
        except Exception as e:
            print(f"Warning: Could not compute disassembler stats: {e}")
            results['disassembler_stats'] = {}

        # Summary
        results['summary'] = {
            'total_binaries': len(stats),
            'total_range_entries': len(range_data),
            'disagreement_rate': self._compute_disagreement_rate(range_data)
        }

        return results

    def _analyze_multiple_datasets(self, loader: MultiDatasetLoader) -> Dict:
        """Analyze multiple datasets"""
        results = {
            'datasets': {},
            'cross_dataset_comparison': {}
        }

        for name, dataset_loader in loader.datasets.items():
            results['datasets'][name] = self._analyze_single_dataset(dataset_loader)

        # Cross-dataset comparison
        combined_stats = loader.get_combined_statistics_dataframe()
        combined_range = loader.get_combined_range_dataframe()

        results['cross_dataset_comparison'] = {
            'statistics_by_dataset': combined_stats.groupby('dataset').mean(numeric_only=True).to_dict(),
            'disagreement_rates_by_dataset': combined_range.groupby('dataset')['has_disagreement'].mean().to_dict()
        }

        return results

    def _analyze_dataframe(self, df: pd.DataFrame) -> Dict:
        """Analyze a pandas DataFrame directly"""
        results = {
            'shape': df.shape,
            'columns': list(df.columns),
            'statistics': {}
        }

        # Compute statistics for numeric columns
        numeric_cols = df.select_dtypes(include=[np.number]).columns
        for col in numeric_cols:
            results['statistics'][col] = {
                'mean': df[col].mean(),
                'std': df[col].std(),
                'min': df[col].min(),
                'max': df[col].max(),
                'count': df[col].count()
            }

        # Categorical analysis
        categorical_cols = df.select_dtypes(include=['object', 'category']).columns
        for col in categorical_cols:
            if col in ['disagreement_type', 'source_file']:
                results['statistics'][col] = df[col].value_counts().to_dict()

        return results

    def _analyze_dict(self, data: Dict) -> Dict:
        """Analyze pre-loaded dictionary data"""
        results = {}

        if 'range_entries' in data:
            results['range_analysis'] = self._analyze_range_entries(data['range_entries'])

        if 'statistics' in data:
            results['statistics_analysis'] = self._analyze_statistics_dict(data['statistics'])

        return results

    def _compute_disassembler_stats(self, df: pd.DataFrame) -> Dict:
        """Compute per-disassembler statistics"""
        disassemblers = ['IDA', 'Objdump', 'Ghidra', 'BinaryNinja', 'Tady', 'Disa']
        stats = {}

        for disasm in disassemblers:
            col = f'{disasm}_in_majority'
            if col in df.columns:
                in_majority = df[col].sum()
                total = len(df)
                stats[disasm] = {
                    'agreement_rate': in_majority / total if total > 0 else 0,
                    'in_majority_count': int(in_majority),
                    'total_entries': int(total)
                }

        # Pairwise agreement rates
        pairwise_cols = [c for c in df.columns if '_rate' in c.lower()]
        if pairwise_cols:
            stats['pairwise'] = {col: df[col].mean() for col in pairwise_cols if col in df.columns}

        return stats

    def _compute_disagreement_rate(self, entries: List) -> float:
        """Compute overall disagreement rate"""
        if not entries:
            return 0.0

        disagreements = sum(1 for e in entries if e.disagreements)
        return disagreements / len(entries)

    def _analyze_range_entries(self, entries: List) -> Dict:
        """Analyze range entries"""
        disagreement_types = defaultdict(int)
        for entry in entries:
            if hasattr(entry, 'disagreements'):
                if entry.disagreements:
                    disagreement_types['has_disagreement'] += 1
                else:
                    disagreement_types['full_agreement'] += 1

        return {
            'total_entries': len(entries),
            'disagreement_breakdown': dict(disagreement_types)
        }

    def _analyze_statistics_dict(self, stats: Dict) -> Dict:
        """Analyze statistics dictionary"""
        all_values = defaultdict(list)

        for binary_name, metrics in stats.items():
            if hasattr(metrics, 'metrics'):
                metrics = metrics.metrics
            for metric, value in metrics.items():
                all_values[metric].append(value)

        return {
            metric: {
                'mean': np.mean(values),
                'std': np.std(values),
                'count': len(values)
            }
            for metric, values in all_values.items()
        }

    def generate_summary_report(self, results: Dict) -> str:
        """Generate a human-readable summary report"""
        lines = []
        lines.append("=" * 60)
        lines.append("STATISTICAL ANALYSIS SUMMARY")
        lines.append("=" * 60)

        if 'dataset_name' in results:
            lines.append(f"\nDataset: {results['dataset_name']}")

        if 'summary' in results:
            summary = results['summary']
            lines.append(f"\nTotal binaries analyzed: {summary.get('total_binaries', 'N/A')}")
            lines.append(f"Total range entries: {summary.get('total_range_entries', 'N/A')}")
            lines.append(f"Disagreement rate: {summary.get('disagreement_rate', 0):.2%}")

        if 'aggregate' in results:
            lines.append("\n--- Aggregate Metrics ---")
            for metric, stats in results['aggregate'].items():
                lines.append(f"{metric}:")
                lines.append(f"  Mean: {stats.get('mean', 0):.2f}%")
                lines.append(f"  Std:  {stats.get('std', 0):.2f}%")
                lines.append(f"  Range: [{stats.get('min', 0):.2f}%, {stats.get('max', 0):.2f}%]")

        if 'disassembler_stats' in results:
            lines.append("\n--- Per-Disassembler Statistics ---")
            for disasm, stats in results['disassembler_stats'].items():
                if isinstance(stats, dict) and 'agreement_rate' in stats:
                    lines.append(f"{disasm}: {stats['agreement_rate']:.2%} in majority")

        lines.append("=" * 60)
        return "\n".join(lines)
