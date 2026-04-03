"""
Report Generation Agent

Generates comprehensive analysis reports
"""
import json
from pathlib import Path
from typing import Dict, List, Optional, Any
from datetime import datetime
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))
from agents.base_agent import BaseAgent, AgentResult
from config import REPORTS_DIR


class ReportAgent(BaseAgent):
    """
    Agent for generating analysis reports

    Generates:
    - Executive summary
    - Detailed statistical reports
    - Pattern analysis reports
    - Per-disassembler performance reports
    - Corner case documentation
    """

    def __init__(self, config: Optional[Dict] = None):
        super().__init__("ReportAgent", config)
        self.output_dir = Path(config.get('output_dir', REPORTS_DIR)) if config else REPORTS_DIR

    def analyze(self, data: Any) -> AgentResult:
        """
        Generate reports from analysis data

        Args:
            data: Dict containing:
                - statistics_results: Results from StatisticsAgent
                - pattern_results: Results from PatternAgent
                - dataset_name: Name of the dataset
                - output_format: 'markdown', 'json', 'html' (default: markdown)

        Returns:
            AgentResult with report generation status
        """
        self.start()

        try:
            output_format = data.get('output_format', 'markdown')
            dataset_name = data.get('dataset_name', 'unknown')

            reports_generated = []

            # Generate executive summary
            summary_path = self._generate_executive_summary(data, dataset_name)
            reports_generated.append(str(summary_path))

            # Generate statistical report
            if 'statistics_results' in data and data['statistics_results']:
                stats_path = self._generate_statistics_report(
                    data['statistics_results'], dataset_name, output_format
                )
                reports_generated.append(str(stats_path))

            # Generate pattern analysis report
            if 'pattern_results' in data and data['pattern_results']:
                pattern_path = self._generate_pattern_report(
                    data['pattern_results'], dataset_name, output_format
                )
                reports_generated.append(str(pattern_path))

            # Generate per-disassembler report
            disasm_path = self._generate_disassembler_report(data, dataset_name)
            reports_generated.append(str(disasm_path))

            # Generate JSON export
            json_path = self._generate_json_export(data, dataset_name)
            reports_generated.append(str(json_path))

            self.finish()
            return self.create_result(
                success=True,
                data={'reports_generated': reports_generated},
                metadata={
                    'execution_time': self.get_execution_time(),
                    'output_dir': str(self.output_dir)
                }
            )

        except Exception as e:
            self.finish()
            return self.create_result(
                success=False,
                errors=[str(e)]
            )

    def _generate_executive_summary(self, data: Dict, dataset_name: str) -> Path:
        """Generate executive summary report"""
        lines = []
        lines.append("# Disassembler Analysis Executive Summary")
        lines.append("")
        lines.append(f"**Dataset:** {dataset_name}")
        lines.append(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")

        # Key findings
        lines.append("## Key Findings")
        lines.append("")

        if 'statistics_results' in data and data['statistics_results']:
            stats = data['statistics_results']
            if isinstance(stats, dict) and 'data' in stats:
                stats_data = stats['data']

                if 'summary' in stats_data:
                    summary = stats_data['summary']
                    lines.append(f"- **Total binaries analyzed:** {summary.get('total_binaries', 'N/A')}")
                    lines.append(f"- **Total comparison points:** {summary.get('total_range_entries', 'N/A')}")
                    if 'disagreement_rate' in summary:
                        lines.append(f"- **Overall disagreement rate:** {summary['disagreement_rate']:.2%}")

        if 'pattern_results' in data and data['pattern_results']:
            patterns = data['pattern_results']
            if isinstance(patterns, dict) and 'data' in patterns:
                pattern_data = patterns['data']
                summary = pattern_data.get('summary', {})

                lines.append(f"- **Patterns detected:** {summary.get('total_patterns', 0)}")
                lines.append(f"- **Corner cases identified:** {summary.get('total_corner_cases', 0)}")

        lines.append("")
        lines.append("## Disassembler Ranking (by agreement with majority)")
        lines.append("")

        # Generate ranking from statistics
        if 'statistics_results' in data and data['statistics_results']:
            stats = data['statistics_results']
            if isinstance(stats, dict) and 'data' in stats:
                stats_data = stats['data']
                if 'disassembler_stats' in stats_data:
                    disasm_stats = stats_data['disassembler_stats']
                    ranking = []
                    for disasm, stats_info in disasm_stats.items():
                        if isinstance(stats_info, dict) and 'agreement_rate' in stats_info:
                            ranking.append((disasm, stats_info['agreement_rate']))

                    ranking.sort(key=lambda x: x[1], reverse=True)
                    for i, (disasm, rate) in enumerate(ranking, 1):
                        lines.append(f"{i}. **{disasm}**: {rate:.2%}")

        lines.append("")
        lines.append("---")
        lines.append("*Report generated by DisassemblerAnalysisAgent*")

        path = self.output_dir / f"{dataset_name}_executive_summary.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, 'w') as f:
            f.write('\n'.join(lines))

        return path

    def _generate_statistics_report(self, results: Dict, dataset_name: str,
                                     output_format: str) -> Path:
        """Generate detailed statistics report"""
        lines = []
        lines.append("# Statistical Analysis Report")
        lines.append(f"**Dataset:** {dataset_name}")
        lines.append("")

        if 'data' in results:
            data = results['data']

            # Summary section
            if 'summary' in data:
                lines.append("## Summary")
                lines.append("")
                for key, value in data['summary'].items():
                    if isinstance(value, float):
                        lines.append(f"- {key}: {value:.4f}")
                    else:
                        lines.append(f"- {key}: {value}")
                lines.append("")

            # Aggregate metrics
            if 'aggregate' in data:
                lines.append("## Aggregate Metrics")
                lines.append("")
                lines.append("| Metric | Mean | Std | Min | Max | Median |")
                lines.append("|--------|------|-----|-----|-----|--------|")
                for metric, stats in sorted(data['aggregate'].items()):
                    lines.append(
                        f"| {metric} | {stats.get('mean', 0):.2f}% | "
                        f"{stats.get('std', 0):.2f}% | {stats.get('min', 0):.2f}% | "
                        f"{stats.get('max', 0):.2f}% | {stats.get('median', 0):.2f}% |"
                    )
                lines.append("")

            # Per-binary stats
            if 'per_binary' in data:
                lines.append("## Per-Binary Statistics")
                lines.append("")
                lines.append("### Agreement Rates by Binary")
                lines.append("")

                # Get all metric keys from first binary
                first_binary_metrics = next(iter(data['per_binary'].values()), {})
                all_metrics = sorted(first_binary_metrics.keys())

                # Build table header with all metrics
                header = "| Binary |"
                divider = "|--------|"
                for metric in all_metrics:
                    header += f" {metric} |"
                    divider += f"------------|"

                lines.append(header)
                lines.append(divider)

                for binary, metrics in list(data['per_binary'].items())[:20]:  # Limit to 20
                    row = f"| {binary} |"
                    for metric in all_metrics:
                        value = metrics.get(metric, 0)
                        row += f" {value:.2f}% |"
                    lines.append(row)

                if len(data['per_binary']) > 20:
                    lines.append(f"\n*... and {len(data['per_binary']) - 20} more binaries*")

        lines.append("")
        lines.append("---")
        lines.append("*Report generated by StatisticsAgent*")

        path = self.output_dir / f"{dataset_name}_statistics.md"
        with open(path, 'w') as f:
            f.write('\n'.join(lines))

        return path

    def _generate_pattern_report(self, results: Dict, dataset_name: str,
                                  output_format: str) -> Path:
        """Generate pattern analysis report"""
        lines = []
        lines.append("# Pattern Analysis Report")
        lines.append(f"**Dataset:** {dataset_name}")
        lines.append("")

        if 'data' in results:
            data = results['data']

            # Summary
            if 'summary' in data:
                summary = data['summary']
                lines.append("## Summary")
                lines.append("")
                lines.append(f"- **Total patterns detected:** {summary.get('total_patterns', 0)}")
                lines.append(f"- **Total corner cases:** {summary.get('total_corner_cases', 0)}")
                lines.append("")

                # Pattern breakdown
                if 'pattern_breakdown' in summary:
                    lines.append("### Pattern Breakdown")
                    lines.append("")
                    lines.append("| Pattern Type | Count |")
                    lines.append("|--------------|-------|")
                    for pattern_type, count in sorted(summary['pattern_breakdown'].items(),
                                                       key=lambda x: x[1], reverse=True):
                        lines.append(f"| {pattern_type} | {count} |")
                    lines.append("")

                # Corner case breakdown
                if 'corner_case_breakdown' in summary:
                    lines.append("### Corner Case Types")
                    lines.append("")
                    lines.append("| Case Type | Count |")
                    lines.append("|-----------|-------|")
                    for case_type, count in sorted(summary['corner_case_breakdown'].items(),
                                                    key=lambda x: x[1], reverse=True):
                        lines.append(f"| {case_type} | {count} |")
                    lines.append("")

                # Severity breakdown
                if 'severity_breakdown' in summary:
                    lines.append("### Corner Case Severity")
                    lines.append("")
                    for severity, count in sorted(summary['severity_breakdown'].items()):
                        lines.append(f"- **{severity}**: {count}")

            # Detailed patterns
            if 'patterns' in results:
                lines.append("")
                lines.append("## Detected Patterns")
                lines.append("")

                # Group by pattern type
                patterns_by_type = {}
                for pattern in results['patterns']:
                    ptype = pattern.get('pattern_type', 'unknown')
                    if ptype not in patterns_by_type:
                        patterns_by_type[ptype] = []
                    patterns_by_type[ptype].append(pattern)

                for ptype, patterns in patterns_by_type.items():
                    lines.append(f"### {ptype}")
                    lines.append("")
                    lines.append(f"*{len(patterns)} occurrences*")
                    lines.append("")

                    # Show sample addresses
                    sample = patterns[:5]
                    for p in sample:
                        addrs = p.get('sample_addresses', [])
                        desc = p.get('description', '')
                        lines.append(f"- Address: `{addrs[0] if addrs else 'N/A'}` - {desc}")

                    if len(patterns) > 5:
                        lines.append(f"\n*... and {len(patterns) - 5} more*")
                    lines.append("")

            # Corner cases
            if 'corner_cases' in results:
                lines.append("")
                lines.append("## Notable Corner Cases")
                lines.append("")

                # Show high severity cases first
                high_severity = [c for c in results['corner_cases']
                                 if c.get('severity') in ['high', 'critical']]

                for case in high_severity[:10]:
                    lines.append(f"### {case['case_type']} at `{case['address']}`")
                    lines.append("")
                    lines.append(f"**File:** {case['source_file']}")
                    lines.append("")
                    lines.append(f"**Description:** {case['description']}")
                    lines.append("")
                    if case.get('notes'):
                        lines.append(f"**Notes:** {case['notes']}")
                    lines.append("")

        lines.append("---")
        lines.append("*Report generated by PatternAgent*")

        path = self.output_dir / f"{dataset_name}_patterns.md"
        with open(path, 'w') as f:
            f.write('\n'.join(lines))

        return path

    def _generate_disassembler_report(self, data: Dict, dataset_name: str) -> Path:
        """Generate per-disassembler performance report"""
        lines = []
        lines.append("# Disassembler Performance Report")
        lines.append(f"**Dataset:** {dataset_name}")
        lines.append("")

        lines.append("## Overview")
        lines.append("")
        lines.append("This report analyzes the performance of each disassembler:")
        lines.append("- IDA Pro")
        lines.append("- Objdump")
        lines.append("- Ghidra")
        lines.append("- Binary Ninja")
        lines.append("- Tady (ML-based)")
        lines.append("- Disa (ML-based)")
        lines.append("")

        # Performance summary
        lines.append("## Performance Summary")
        lines.append("")

        if 'statistics_results' in data and data['statistics_results']:
            stats = data['statistics_results']
            if isinstance(stats, dict) and 'data' in stats:
                stats_data = stats['data']

                if 'aggregate' in stats_data:
                    lines.append("### Pairwise Agreement Rates")
                    lines.append("")

                    # Extract key metrics
                    aggregate = stats_data['aggregate']
                    key_metrics = ['all_match', 'ida_obj_rate', 'ida_ghi_rate',
                                   'ida_bin_rate', 'ida_tady_rate', 'ida_disa_rate']

                    for metric in key_metrics:
                        if metric in aggregate:
                            m = aggregate[metric]
                            lines.append(
                                f"- **{metric}**: {m.get('mean', 0):.2f}% "
                                f"(σ={m.get('std', 0):.2f}%, range: [{m.get('min', 0):.2f}%, {m.get('max', 0):.2f}%])"
                            )

        lines.append("")

        # Generate data-driven analysis
        analysis = self._analyze_disassembler_performance(data)
        lines.extend(analysis)

        lines.append("---")
        lines.append("*Report generated by ReportAgent*")

        path = self.output_dir / f"{dataset_name}_disassembler_performance.md"
        with open(path, 'w') as f:
            f.write('\n'.join(lines))

        return path

    def _generate_json_export(self, data: Dict, dataset_name: str) -> Path:
        """Generate JSON export of all results"""
        export_data = {
            'dataset_name': dataset_name,
            'generated_at': datetime.now().isoformat(),
            'statistics': data.get('statistics_results', {}).get('data', {}),
            'patterns': data.get('pattern_results', {}).get('data', {}),
        }

        path = self.output_dir / f"{dataset_name}_full_export.json"
        with open(path, 'w') as f:
            json.dump(export_data, f, indent=2, default=str)

        return path

    def _analyze_disassembler_performance(self, data: Dict) -> List[str]:
        """
        Analyze disassembler performance based on actual statistics data

        Categorizes disassemblers by their algorithm type:
        - Linear Sweep: Objdump
        - Recursive Descent: IDA Pro, Ghidra, Binary Ninja
        - ML-based: Tady, Disa

        Returns list of markdown lines with observations and recommendations
        """
        lines = []

        if 'statistics_results' not in data or not data['statistics_results']:
            lines.append("## Disassembler Performance Analysis")
            lines.append("")
            lines.append("### Key Observations")
            lines.append("")
            lines.append("No statistics data available for analysis.")
            lines.append("")
            lines.append("## Recommendations")
            lines.append("")
            lines.append("Generate statistics first to enable data-driven analysis.")
            lines.append("")
            return lines

        stats = data['statistics_results']
        if not isinstance(stats, dict) or 'data' not in stats:
            lines.append("## Disassembler Performance Analysis")
            lines.append("")
            lines.append("### Key Observations")
            lines.append("")
            lines.append("Invalid statistics data format.")
            lines.append("")
            return lines

        stats_data = stats['data']
        aggregate = stats_data.get('aggregate', {})

        if not aggregate:
            lines.append("## Disassembler Performance Analysis")
            lines.append("")
            lines.append("### Key Observations")
            lines.append("")
            lines.append("No aggregate statistics available.")
            lines.append("")
            return lines

        # Disassembler classification by algorithm
        disasm_classification = {
            'Linear Sweep': ['Objdump'],
            'Recursive Descent': ['IDA', 'Ghidra', 'Binary Ninja'],
            'ML-based': ['Tady', 'Disa']
        }

        # Metric mapping for each disassembler
        disasm_metrics = {
            'Objdump': ['ida_obj_rate', 'obj_Ghi_rate', 'obj_bin_rate', 'Disa_Obj_rate', 'Tady_Obj_rate'],
            'IDA': ['ida_obj_rate', 'ida_Ghi_rate', 'ida_bin_rate', 'ida_Disa_rate', 'ida_Tady_rate'],
            'Ghidra': ['ida_Ghi_rate', 'obj_Ghi_rate', 'Ghi_bin_rate', 'Disa_Ghi_rate', 'Tady_Ghi_rate'],
            'Binary Ninja': ['ida_bin_rate', 'obj_bin_rate', 'Ghi_bin_rate', 'Disa_bin_rate', 'Tady_bin_rate'],
            'Tady': ['ida_Tady_rate', 'Disa_Tady_rate', 'Tady_Obj_rate', 'Tady_Ghi_rate', 'Tady_bin_rate'],
            'Disa': ['ida_Disa_rate', 'Disa_Tady_rate', 'Disa_Obj_rate', 'Disa_Ghi_rate', 'Disa_bin_rate']
        }

        lines.append("## Disassembler Performance Analysis")
        lines.append("")
        lines.append("### Algorithm Classification")
        lines.append("")
        lines.append("| Disassembler | Algorithm | Key Characteristics |")
        lines.append("|--------------|-----------|---------------------|")
        lines.append("| **Objdump** | Linear Sweep | Simple, fast, conservative |")
        lines.append("| **IDA Pro** | Recursive Descent | Control-flow aware, handles indirect jumps |")
        lines.append("| **Ghidra** | Recursive Descent | Open-source, modular analysis |")
        lines.append("| **Binary Ninja** | Recursive Descent | Modern API, hybrid approach |")
        lines.append("| **Tady** | ML-based | Learning-based, handles unknown patterns |")
        lines.append("| **Disa** | ML-based | Attention-based, context-aware |")
        lines.append("")

        lines.append("### Key Observations")
        lines.append("")

        # Calculate average agreement rates for each disassembler
        disasm_avgs = {}
        for disasm, keys in disasm_metrics.items():
            values = [aggregate[k].get('mean', 0) for k in keys if k in aggregate]
            if values:
                disasm_avgs[disasm] = sum(values) / len(values)

        # Overall consistency
        all_match = aggregate.get('all_match', {})
        all_match_mean = all_match.get('mean', 0)
        all_match_std = all_match.get('std', 0)
        all_match_min = all_match.get('min', 0)
        all_match_max = all_match.get('max', 0)

        lines.append(f"1. **Overall Consistency**: All disassemblers agree on {all_match_mean:.2f}% of comparisons")
        lines.append(f"   - Standard deviation: {all_match_std:.2f}% (lower = more consistent)")
        lines.append(f"   - Range: [{all_match_min:.2f}%, {all_match_max:.2f}%]")

        # Stability assessment
        if all_match_std < 5:
            stability = "highly consistent"
        elif all_match_std < 10:
            stability = "moderately consistent"
        elif all_match_std < 20:
            stability = "variable"
        else:
            stability = "highly variable"
        lines.append(f"   - Stability: {stability}")
        lines.append("")

        # Performance ranking
        sorted_disasms = sorted(disasm_avgs.items(), key=lambda x: x[1], reverse=True)
        lines.append("2. **Overall Performance Ranking** (by average agreement rate):")
        lines.append("")
        for i, (disasm, avg) in enumerate(sorted_disasms, 1):
            lines.append(f"   {i}. **{disasm}**: {avg:.2f}% average agreement")
        lines.append("")

        # Algorithm type analysis
        lines.append("3. **Analysis by Algorithm Type**")
        lines.append("")

        for algo_type, disasms in disasm_classification.items():
            values = [disasm_avgs.get(d, 0) for d in disasms if d in disasm_avgs]
            if values:
                avg_value = sum(values) / len(values)
                disasm_names = ', '.join(disasms)
                lines.append(f"   **{algo_type}** ({disasm_names}): {avg_value:.2f}%")
        lines.append("")

        # Linear Sweep vs Recursive Descent
        lines.append("4. **Linear Sweep vs Recursive Descent**")
        lines.append("")

        linear_sweep = disasm_avgs.get('Objdump', 0)
        rd_tools = [disasm_avgs.get(d, 0) for d in ['IDA', 'Ghidra', 'Binary Ninja'] if d in disasm_avgs]
        rd_avg = sum(rd_tools) / len(rd_tools) if rd_tools else 0

        lines.append(f"   - **Linear Sweep (Objdump)**: {linear_sweep:.2f}%")
        lines.append(f"   - **Recursive Descent Average**: {rd_avg:.2f}%")

        if rd_avg > linear_sweep + 3:
            lines.append(f"   - Recursive descent tools outperform linear sweep by {rd_avg - linear_sweep:.2f}%")
            lines.append("     *Likely due to better handling of indirect jumps and control flow*")
        elif linear_sweep > rd_avg + 3:
            lines.append(f"   - Linear sweep outperforms recursive descent by {linear_sweep - rd_avg:.2f}%")
            lines.append("     *May indicate the dataset has straightforward code structure*")
        else:
            lines.append(f"   - No significant difference between algorithms ({abs(rd_avg - linear_sweep):.2f}%)")
        lines.append("")

        # ML vs Traditional analysis
        lines.append("5. **ML-based vs Traditional Analysis**")
        lines.append("")

        ml_tools = [disasm_avgs.get(d, 0) for d in ['Tady', 'Disa'] if d in disasm_avgs]
        ml_avg = sum(ml_tools) / len(ml_tools) if ml_tools else 0

        trad_tools = [disasm_avgs.get(d, 0) for d in ['IDA', 'Ghidra', 'Binary Ninja', 'Objdump'] if d in disasm_avgs]
        trad_avg = sum(trad_tools) / len(trad_tools) if trad_tools else 0

        lines.append(f"   - **ML-based Average**: {ml_avg:.2f}%")
        lines.append(f"   - **Traditional Average**: {trad_avg:.2f}%")

        if ml_avg > trad_avg + 3:
            lines.append(f"   - ML-based tools show {ml_avg - trad_avg:.2f}% higher agreement")
            lines.append("     *ML models may have seen similar patterns during training*")
        elif trad_avg > ml_avg + 3:
            lines.append(f"   - Traditional tools show {trad_avg - ml_avg:.2f}% higher agreement")
            lines.append("     *ML models may need training on this dataset type*")
        else:
            lines.append(f"   - Performance difference is minimal ({abs(ml_avg - trad_avg):.2f}%)")
            lines.append("     *Both approaches are equally effective for this dataset*")
        lines.append("")

        # Cross-algorithm agreement
        lines.append("6. **Cross-Algorithm Agreement Analysis**")
        lines.append("")

        # Linear Sweep vs others
        linear_vs_rd = [aggregate.get('ida_obj_rate', {}).get('mean', 0),
                       aggregate.get('obj_Ghi_rate', {}).get('mean', 0),
                       aggregate.get('obj_bin_rate', {}).get('mean', 0)]
        if linear_vs_rd:
            linear_vs_rd_avg = sum(v for v in linear_vs_rd if v > 0) / len([v for v in linear_vs_rd if v > 0])
            lines.append(f"   - **Linear Sweep vs Recursive Descent**: {linear_vs_rd_avg:.2f}% agreement")

        # ML vs Traditional
        ml_vs_trad_metrics = [aggregate.get(k, {}).get('mean', 0) for k in aggregate
                              if 'disa' in k.lower() or 'tady' in k.lower()
                              and ('ida' in k.lower() or 'obj' in k.lower() or 'ghi' in k.lower() or 'bin' in k.lower())]
        if ml_vs_trad_metrics:
            ml_vs_trad_avg = sum(v for v in ml_vs_trad_metrics if v > 0) / len([v for v in ml_vs_trad_metrics if v > 0])
            lines.append(f"   - **ML vs Traditional**: {ml_vs_trad_avg:.2f}% agreement")
        lines.append("")

        # Generate data-driven recommendations
        lines.append("## Recommendations")
        lines.append("")

        # Overall quality assessment
        if all_match_mean > 95:
            quality = "excellent"
            lines.append(f"### Dataset Quality: {quality}")
            lines.append("")
            lines.append(f"**Observation**: {all_match_mean:.2f}% overall agreement indicates high-quality, well-behaved binaries.")
            lines.append("")
            lines.append("**Recommendations**:")
            lines.append("- Any top-performing disassembler can be used confidently")
            lines.append("- For maximum accuracy: use consensus of top 2 tools")
        elif all_match_mean > 85:
            quality = "good"
            lines.append(f"### Dataset Quality: {quality}")
            lines.append("")
            lines.append(f"**Observation**: {all_match_mean:.2f}% agreement with {100-all_match_mean:.1f}% disagreement.")
            lines.append("")
            lines.append("**Recommendations**:")
            lines.append("- Use tools with highest agreement rates")
            lines.append(f"- Review {100-all_match_mean:.1f}% disagreement regions for critical analysis")
            lines.append("- Consider cross-validation with multiple tools")
        elif all_match_mean > 70:
            quality = "moderate"
            lines.append(f"### Dataset Quality: {quality}")
            lines.append("")
            lines.append(f"**Observation**: {100-all_match_mean:.1f}% disagreement indicates challenging cases.")
            lines.append("")
            lines.append("**Recommendations**:")
            lines.append("- **Do not rely on single disassembler**")
            lines.append("- Use majority consensus approach")
            lines.append("- Manual review recommended for disagreements")
            lines.append("- Investigate low-agreement binaries (<80%)")
        else:
            quality = "poor"
            lines.append(f"### Dataset Quality: {quality}")
            lines.append("")
            lines.append(f"**Observation**: {100-all_match_mean:.1f}% disagreement - highly challenging/obfuscated.")
            lines.append("")
            lines.append("**Recommendations**:")
            lines.append("- **Use consensus of ALL tools**")
            lines.append("- Manual verification essential")
            lines.append("- Consider deobfuscation tools")
            lines.append("- Use disagreements to identify novel patterns")

        # Algorithm-specific recommendations
        lines.append("")
        lines.append("### Algorithm-Specific Recommendations")
        lines.append("")

        # Linear sweep recommendation
        if linear_sweep < 85:
            lines.append(f"**Linear Sweep (Objdump) shows lower performance** ({linear_sweep:.2f}%)")
            lines.append("- Code may contain complex control flow")
            lines.append("- Recommend: Recursive descent or ML-based tools")
        elif linear_sweep > 95:
            lines.append(f"**Linear Sweep performs well** ({linear_sweep:.2f}%)")
            lines.append("- Code structure appears straightforward")
            lines.append("- Linear sweep may be sufficient for similar datasets")

        # ML vs Traditional recommendation
        if ml_avg > trad_avg + 5:
            lines.append("")
            lines.append(f"**ML-based tools excel on this dataset** ({ml_avg:.2f}% vs {trad_avg:.2f}%)")
            lines.append("- Consider using ML tools for similar code")
            lines.append("- Good candidate for ML model training")
        elif trad_avg > ml_avg + 5:
            lines.append("")
            lines.append(f"**Traditional tools excel on this dataset** ({trad_avg:.2f}% vs {ml_avg:.2f}%)")
            lines.append("- ML models may need domain-specific training")
            lines.append("- Traditional tools more reliable for this type")

        # Stability-based recommendations
        lines.append("")
        lines.append("### Stability Considerations")
        lines.append("")

        if all_match_std < 5:
            lines.append(f"**High Stability** (σ={all_match_std:.2f}%): Consistent behavior across binaries.")
            lines.append("- Safe to use any top-performing tool")
        elif all_match_std < 10:
            lines.append(f"**Moderate Stability** (σ={all_match_std:.2f}%): Some variation.")
            lines.append("- Consider binary-by-binary evaluation")
        elif all_match_std < 20:
            lines.append(f"**Variable** (σ={all_match_std:.2f}%): Significant variation.")
            lines.append("- Review per-binary statistics")
            lines.append("- Use conservative tools for unknown binaries")
        else:
            lines.append(f"**Low Stability** (σ={all_match_std:.2f}%): Highly unpredictable.")
            lines.append("- **Do NOT rely on automated analysis alone**")
            lines.append("- Manual verification essential")

        # Critical warnings
        if all_match_min < 50:
            lines.append("")
            lines.append("### ⚠️ Critical Alert")
            lines.append(f"**Severe disagreement**: Some binaries show only {all_match_min:.2f}% agreement.")
            lines.append("- Likely causes:")
            lines.append("  - Packed/encrypted code")
            lines.append("  - Anti-disassembly techniques")
            lines.append("  - Novel instruction patterns")
            lines.append("- Specialized analysis recommended")

        # Tool-specific insights
        lines.append("")
        lines.append("### Top Performers")
        lines.append("")

        top_3 = sorted_disasms[:3]
        top_names = [d[0] for d in top_3]
        top_avgs = [d[1] for d in top_3]

        lines.append(f"**Recommended for production**: {', '.join(top_names)}")
        lines.append(f"- Average agreement: {sum(top_avgs)/len(top_avgs):.2f}%")
        lines.append(f"- Most stable: {sorted_disasms[0][0]}")

        return lines
