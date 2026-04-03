"""
Cross-Dataset Comparison Analyzer

Compare analysis results across multiple datasets to identify trends and patterns
"""
import sys
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).parent.parent))
from agents.base_agent import BaseAgent, AgentResult
from config import REPORTS_DIR


class CrossDatasetAnalyzer(BaseAgent):
    """
    Agent for cross-dataset comparison analysis

    Analyzes:
    - Disassembler performance across datasets
    - Pattern distribution differences
    - Common corner cases
    - Dataset-specific characteristics
    """

    def __init__(self, config: Optional[Dict] = None):
        super().__init__("CrossDatasetAnalyzer", config)
        self.output_dir = Path(config.get('output_dir', REPORTS_DIR)) if config else REPORTS_DIR

    def analyze(self, data: Any) -> AgentResult:
        """
        Perform cross-dataset analysis

        Args:
            data: Dict containing:
                - datasets: Dict of dataset_name -> analysis_results

        Returns:
            AgentResult with cross-dataset comparison
        """
        self.start()

        try:
            datasets = data.get('datasets', {})

            if not datasets:
                self.finish()
                return self.create_result(
                    success=False,
                    errors=['No dataset results provided']
                )

            # Extract metrics from each dataset
            dataset_metrics = {}
            for name, results in datasets.items():
                metrics = self._extract_metrics(results)
                dataset_metrics[name] = metrics

            # Compare disassembler performance
            disasm_comparison = self._compare_disassemblers(dataset_metrics)

            # Compare pattern distributions
            pattern_comparison = self._compare_patterns(dataset_metrics)

            # Identify dataset characteristics
            dataset_chars = self._analyze_dataset_characteristics(dataset_metrics)

            # Generate cross-dataset report
            report_path = self._generate_report(
                dataset_metrics, disasm_comparison, pattern_comparison, dataset_chars
            )

            self.finish()
            return self.create_result(
                success=True,
                data={
                    'dataset_metrics': dataset_metrics,
                    'disassembler_comparison': disasm_comparison,
                    'pattern_comparison': pattern_comparison,
                    'dataset_characteristics': dataset_chars,
                    'report_path': str(report_path)
                },
                metadata={
                    'datasets_analyzed': len(datasets),
                    'execution_time': self.get_execution_time()
                }
            )

        except Exception as e:
            self.finish()
            return self.create_result(
                success=False,
                errors=[str(e)]
            )

    def _extract_metrics(self, results: Dict) -> Dict:
        """Extract key metrics from dataset results"""

        metrics = {
            'name': results.get('dataset_name', 'unknown'),
            'binaries': 0,
            'comparison_points': 0,
            'disagreement_rate': 0,
            'patterns': 0,
            'corner_cases': 0,
            'disassembler_stats': {},
            'pattern_breakdown': {},
            'corner_case_breakdown': {}
        }

        # Extract from statistics - handle both flat and nested structures
        if 'statistics' in results and results['statistics']:
            stats_data = results['statistics']

            # Handle nested structure {'data': {...}}
            if isinstance(stats_data, dict) and 'data' in stats_data:
                stats_data = stats_data['data']

            summary = stats_data.get('summary', {})

            metrics['binaries'] = summary.get('total_binaries', 0)
            metrics['comparison_points'] = summary.get('total_range_entries', 0)
            metrics['disagreement_rate'] = summary.get('disagreement_rate', 0)

            # Disassembler stats
            if 'disassembler_stats' in stats_data:
                for disasm, stats in stats_data['disassembler_stats'].items():
                    if isinstance(stats, dict) and 'agreement_rate' in stats:
                        metrics['disassembler_stats'][disasm] = stats['agreement_rate']

        # Extract from patterns - handle both flat and nested structures
        if 'patterns' in results and results['patterns']:
            pattern_data = results['patterns']

            # Handle nested structure {'data': {...}}
            if isinstance(pattern_data, dict) and 'data' in pattern_data:
                pattern_data = pattern_data['data']

            summary = pattern_data.get('summary', {})

            metrics['patterns'] = summary.get('total_patterns', 0)
            metrics['corner_cases'] = summary.get('total_corner_cases', 0)
            metrics['pattern_breakdown'] = summary.get('pattern_breakdown', {})
            metrics['corner_case_breakdown'] = summary.get('corner_case_breakdown', {})

        return metrics

    def _compare_disassemblers(self, dataset_metrics: Dict) -> Dict:
        """Compare disassembler performance across datasets"""

        disassemblers = ['IDA', 'Objdump', 'Ghidra', 'BinaryNinja', 'Tady', 'Disa']
        comparison = {
            'by_disassembler': {},
            'ranking_changes': [],
            'consistent_performers': [],
            'variable_performers': []
        }

        # Collect performance by disassembler
        for disasm in disassemblers:
            performances = []
            for name, metrics in dataset_metrics.items():
                if disasm in metrics['disassembler_stats']:
                    rate = metrics['disassembler_stats'][disasm]
                    performances.append((name, rate))

            if performances:
                rates = [p[1] for p in performances]
                comparison['by_disassembler'][disasm] = {
                    'mean': sum(rates) / len(rates),
                    'min': min(rates),
                    'max': max(rates),
                    'std': self._calculate_std(rates),
                    'datasets': performances
                }

        # Identify consistent and variable performers
        for disasm, data in comparison['by_disassembler'].items():
            if data['std'] < 0.05:  # Low variance
                comparison['consistent_performers'].append(disasm)
            elif data['std'] > 0.15:  # High variance
                comparison['variable_performers'].append(disasm)

        return comparison

    def _compare_patterns(self, dataset_metrics: Dict) -> Dict:
        """Compare pattern distributions across datasets"""

        comparison = {
            'pattern_density': {},  # patterns per comparison point
            'common_patterns': [],
            'dataset_specific_patterns': {}
        }

        all_pattern_types = set()

        # Calculate pattern density
        for name, metrics in dataset_metrics.items():
            points = metrics['comparison_points']
            patterns = metrics['patterns']

            if points > 0:
                comparison['pattern_density'][name] = patterns / points

            # Collect all pattern types
            all_pattern_types.update(metrics['pattern_breakdown'].keys())

        # Find common patterns (present in all datasets)
        common_patterns = []
        for pattern_type in all_pattern_types:
            present_in = sum(
                1 for m in dataset_metrics.values()
                if pattern_type in m['pattern_breakdown']
            )
            if present_in == len(dataset_metrics):
                common_patterns.append(pattern_type)

        comparison['common_patterns'] = common_patterns

        # Find dataset-specific patterns
        for name, metrics in dataset_metrics.items():
            specific = []
            for pattern_type in metrics['pattern_breakdown']:
                present_in = sum(
                    1 for m in dataset_metrics.values()
                    if pattern_type in m['pattern_breakdown']
                )
                if present_in == 1:
                    specific.append(pattern_type)
            if specific:
                comparison['dataset_specific_patterns'][name] = specific

        return comparison

    def _analyze_dataset_characteristics(self, dataset_metrics: Dict) -> Dict:
        """Analyze characteristics of each dataset"""

        characteristics = {}

        for name, metrics in dataset_metrics.items():
            chars = {
                'size_category': self._categorize_size(metrics['comparison_points']),
                'complexity': self._assess_complexity(metrics),
                'disagreement_level': self._categorize_disagreement(metrics['disagreement_rate']),
                'ml_traditional_gap': self._calculate_ml_traditional_gap(metrics),
                'notable_features': []
            }

            # Identify notable features
            if metrics['disagreement_rate'] > 0.99:
                chars['notable_features'].append('Very high disagreement rate')
            if metrics['corner_cases'] > metrics['patterns'] * 0.9:
                chars['notable_features'].append('High corner case ratio')

            characteristics[name] = chars

        return characteristics

    def _categorize_size(self, points: int) -> str:
        if points < 100000:
            return 'small'
        elif points < 500000:
            return 'medium'
        else:
            return 'large'

    def _assess_complexity(self, metrics: Dict) -> str:
        pattern_density = metrics['patterns'] / max(metrics['comparison_points'], 1)
        if pattern_density > 2:
            return 'high'
        elif pattern_density > 1:
            return 'medium'
        else:
            return 'low'

    def _categorize_disagreement(self, rate: float) -> str:
        if rate > 0.95:
            return 'very_high'
        elif rate > 0.8:
            return 'high'
        elif rate > 0.5:
            return 'medium'
        else:
            return 'low'

    def _calculate_ml_traditional_gap(self, metrics: Dict) -> float:
        """Calculate performance gap between ML and traditional disassemblers"""
        ml_disassemblers = ['Tady', 'Disa']
        traditional = ['IDA', 'Objdump', 'Ghidra']

        ml_rates = [
            metrics['disassembler_stats'].get(d, 0)
            for d in ml_disassemblers
            if d in metrics['disassembler_stats']
        ]
        trad_rates = [
            metrics['disassembler_stats'].get(d, 0)
            for d in traditional
            if d in metrics['disassembler_stats']
        ]

        ml_avg = sum(ml_rates) / len(ml_rates) if ml_rates else 0
        trad_avg = sum(trad_rates) / len(trad_rates) if trad_rates else 0

        return trad_avg - ml_avg

    def _calculate_std(self, values: List[float]) -> float:
        """Calculate standard deviation"""
        if len(values) < 2:
            return 0
        mean = sum(values) / len(values)
        variance = sum((x - mean) ** 2 for x in values) / len(values)
        return variance ** 0.5

    def _generate_report(self, dataset_metrics: Dict, disasm_comparison: Dict,
                         pattern_comparison: Dict, dataset_chars: Dict) -> Path:
        """Generate cross-dataset comparison report"""

        lines = []
        lines.append("# Cross-Dataset Comparison Report")
        lines.append("")
        lines.append(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"**Datasets:** {', '.join(dataset_metrics.keys())}")
        lines.append("")

        # Overview table
        lines.append("## Overview")
        lines.append("")
        lines.append("| Dataset | Binaries | Comparison Points | Disagreement Rate | Patterns | Corner Cases |")
        lines.append("|---------|----------|-------------------|-------------------|----------|--------------|")

        for name, metrics in dataset_metrics.items():
            lines.append(
                f"| {name} | {metrics['binaries']} | {metrics['comparison_points']:,} | "
                f"{metrics['disagreement_rate']:.2%} | {metrics['patterns']:,} | {metrics['corner_cases']:,} |"
            )

        lines.append("")

        # Disassembler performance comparison
        lines.append("## Disassembler Performance Comparison")
        lines.append("")
        lines.append("### Mean Agreement Rates Across Datasets")
        lines.append("")
        lines.append("| Disassembler | Mean | Min | Max | Std Dev |")
        lines.append("|--------------|------|-----|-----|---------|")

        for disasm, data in disasm_comparison['by_disassembler'].items():
            lines.append(
                f"| {disasm} | {data['mean']:.2%} | {data['min']:.2%} | "
                f"{data['max']:.2%} | {data['std']:.4f} |"
            )

        lines.append("")

        if disasm_comparison['consistent_performers']:
            lines.append("**Consistent Performers:** " + ", ".join(disasm_comparison['consistent_performers']))
            lines.append("")

        if disasm_comparison['variable_performers']:
            lines.append("**Variable Performers:** " + ", ".join(disasm_comparison['variable_performers']))
            lines.append("")

        # Pattern analysis
        lines.append("## Pattern Analysis")
        lines.append("")
        lines.append("### Pattern Density (Patterns per Comparison Point)")
        lines.append("")
        for name, density in pattern_comparison['pattern_density'].items():
            lines.append(f"- {name}: {density:.4f}")

        lines.append("")
        lines.append("### Common Patterns (Present in All Datasets)")
        lines.append("")
        for pattern in pattern_comparison['common_patterns']:
            lines.append(f"- {pattern}")

        lines.append("")

        # Dataset characteristics
        lines.append("## Dataset Characteristics")
        lines.append("")

        for name, chars in dataset_chars.items():
            lines.append(f"### {name}")
            lines.append("")
            lines.append(f"- **Size:** {chars['size_category']}")
            lines.append(f"- **Complexity:** {chars['complexity']}")
            lines.append(f"- **Disagreement Level:** {chars['disagreement_level']}")
            lines.append(f"- **ML-Traditional Gap:** {chars['ml_traditional_gap']:.2%}")

            if chars['notable_features']:
                lines.append(f"- **Notable Features:**")
                for feature in chars['notable_features']:
                    lines.append(f"  - {feature}")

            lines.append("")

        # Conclusions
        lines.append("## Conclusions")
        lines.append("")

        # Find best and worst performing disassemblers
        all_rates = {}
        for disasm, data in disasm_comparison['by_disassembler'].items():
            all_rates[disasm] = data['mean']

        if all_rates:
            best = max(all_rates, key=all_rates.get)
            worst = min(all_rates, key=all_rates.get)
            lines.append(f"1. **Best Overall Performer:** {best} ({all_rates[best]:.2%})")
            lines.append(f"2. **Most Variable:** {disasm_comparison['variable_performers'][0] if disasm_comparison['variable_performers'] else 'None identified'}")
            lines.append(f"3. **Most Consistent:** {disasm_comparison['consistent_performers'][0] if disasm_comparison['consistent_performers'] else 'None identified'}")

        lines.append("")
        lines.append("---")
        lines.append("*Report generated by CrossDatasetAnalyzer*")

        path = self.output_dir / "cross_dataset_comparison.md"
        with open(path, 'w') as f:
            f.write('\n'.join(lines))

        return path
