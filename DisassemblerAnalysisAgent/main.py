#!/usr/bin/env python3
"""
Disassembler Analysis Agent - Main Entry Point

Analyze disassembler comparison data using multi-agent architecture
"""
import argparse
import sys
from pathlib import Path
from typing import List, Optional

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent))

from config import (
    DEFAULT_DATASET_PATHS,
    OUTPUT_DIR,
    REPORTS_DIR,
    VISUALIZATION_DIR,
    AnalysisConfig
)
from data_loaders.data_loader import DisassemblerDataLoader, MultiDatasetLoader
from agents.statistics_agent import StatisticsAgent
from agents.pattern_agent import PatternAgent
from agents.report_agent import ReportAgent
from agents.compare_range_agent import CompareRangeAgent
from analyzers.html_report_generator import HTMLReportGenerator
from analyzers.cross_dataset_analyzer import CrossDatasetAnalyzer
from visualizers.chart_generator import ChartGenerator


def print_banner():
    """Print application banner"""
    print("""
╔═══════════════════════════════════════════════════════════╗
║        Disassembler Analysis Agent                        ║
║        Multi-Agent Architecture for                       ║
║        Disassembler Comparison Analysis                   ║
╚═══════════════════════════════════════════════════════════╝
    """)


def analyze_dataset(dataset_path: Path, verbose: bool = False,
                    generate_html: bool = True, generate_charts: bool = True,
                    run_compare_range: bool = False,
                    use_agent_output: bool = False) -> dict:
    """
    Run full analysis pipeline on a dataset

    Args:
        dataset_path: Path to dataset directory
        verbose: Enable verbose output
        generate_html: Whether to generate HTML report
        generate_charts: Whether to generate visualizations
        run_compare_range: Whether to run CompareRangeAgent first
        use_agent_output: Whether to use Final_Range_agent output (default: Final_Range)

    Returns:
        Dictionary with analysis results
    """
    print(f"\n{'='*60}")
    print(f"Analyzing dataset: {dataset_path.name}")
    print(f"{'='*60}")

    results = {}

    # Step 0: Run CompareRangeAgent (optional)
    if run_compare_range:
        print(f"\n[0/5] Running CompareRangeAgent...")
        compare_range_agent = CompareRangeAgent()
        compare_range_result = compare_range_agent.analyze({
            'dataset_path': str(dataset_path),
            'file_names': None  # Process all files
        })

        if compare_range_result.success:
            summary = compare_range_result.data.get('summary', {})
            print(f"  - CompareRangeAgent completed")
            print(f"  - Files processed: {summary.get('total_files_processed', 0)}")
            print(f"  - Total addresses: {summary.get('total_addresses_processed', 0)}")
            print(f"  - Total ranges: {summary.get('total_ranges_generated', 0)}")
            results['compare_range'] = compare_range_result.data
        else:
            print(f"  - CompareRangeAgent failed: {compare_range_result.errors}")
            results['compare_range'] = None

    # Step 1: Load data
    print("\n[1/4] Loading data...")
    loader = DisassemblerDataLoader(dataset_path, use_agent_output=use_agent_output)

    range_data = loader.load_range_data()
    print(f"  - Loaded {len(range_data)} range entries")

    statistics = loader.load_statistics()
    print(f"  - Loaded statistics for {len(statistics)} binaries")

    compare_data = loader.load_compare_data()
    print(f"  - Loaded compare data for {len(compare_data)} binaries")

    results['data_summary'] = {
        'range_entries': len(range_data),
        'statistics_count': len(statistics),
        'compare_files': len(compare_data)
    }

    # Step 2: Statistical Analysis
    print("\n[2/4] Running statistical analysis...")
    stats_agent = StatisticsAgent(use_agent_output=use_agent_output)
    stats_result = stats_agent.analyze(loader)

    if stats_result.success:
        print(f"  - Statistical analysis completed")
        results['statistics'] = stats_result.data
    else:
        print(f"  - Statistical analysis failed: {stats_result.errors}")
        results['statistics'] = None

    # Step 3: Pattern Recognition
    print("\n[3/4] Running pattern recognition...")
    pattern_agent = PatternAgent()
    pattern_result = pattern_agent.analyze({
        'range_entries': range_data,
        'compare_entries': compare_data
    })

    if pattern_result.success:
        print(f"  - Found {pattern_result.metadata.get('patterns_found', 0)} patterns")
        print(f"  - Found {pattern_result.metadata.get('corner_cases_found', 0)} corner cases")
        results['patterns'] = pattern_result.data
    else:
        print(f"  - Pattern analysis failed: {pattern_result.errors}")
        results['patterns'] = None

    # Step 4: Generate Reports
    print("\n[4/4] Generating reports...")
    report_agent = ReportAgent()
    report_result = report_agent.analyze({
        'statistics_results': stats_result.__dict__ if stats_result.success else {},
        'pattern_results': pattern_result.__dict__ if pattern_result.success else {},
        'dataset_name': dataset_path.name
    })

    if report_result.success:
        print(f"  - Generated reports:")
        for report_path in report_result.data.get('reports_generated', []):
            print(f"    * {report_path}")
        results['reports'] = report_result.data
    else:
        print(f"  - Report generation failed: {report_result.errors}")
        results['reports'] = None

    # Step 5: Generate HTML Report (optional)
    if generate_html and stats_result.success:
        print("\n[5/6] Generating HTML report...")
        html_generator = HTMLReportGenerator()

        # Combine data for HTML report
        html_data = {
            'statistics_results': stats_result.__dict__ if stats_result.success else {},
            'pattern_results': pattern_result.__dict__ if pattern_result.success else {},
            'dataset_name': dataset_path.name
        }

        html_path = html_generator.generate_full_report(html_data, dataset_path.name)
        print(f"  - Generated HTML report: {html_path}")
        results['html_report'] = str(html_path)

    # Step 6: Generate Visualizations (optional)
    if generate_charts and stats_result.success:
        print("\n[6/6] Generating visualizations...")
        chart_generator = ChartGenerator()

        viz_data = {
            'statistics': stats_result.data if stats_result.success else {},
            'patterns': pattern_result.data if pattern_result.success else {}
        }

        # Skip visualization if no data
        if viz_data['statistics'] or viz_data['patterns']:
            chart_paths = chart_generator.generate_all_visualizations(viz_data)
            for chart_path in chart_paths:
                print(f"  - Generated chart: {chart_path}")
            results['visualizations'] = [str(p) for p in chart_paths]
        else:
            print("  - Skipped: No data available for visualization")
            results['visualizations'] = []

    return results


def analyze_multiple_datasets(dataset_paths: List[Path], verbose: bool = False,
                               cross_dataset: bool = True,
                               run_compare_range: bool = False,
                               use_agent_output: bool = False) -> dict:
    """
    Run analysis on multiple datasets with cross-dataset comparison

    Args:
        dataset_paths: List of dataset paths
        verbose: Enable verbose output
        cross_dataset: Whether to perform cross-dataset comparison
        run_compare_range: Whether to run CompareRangeAgent first
        use_agent_output: Whether to use Final_Range_agent output

    Returns:
        Dictionary with combined analysis results
    """
    print(f"\n{'='*60}")
    print(f"Analyzing {len(dataset_paths)} datasets")
    print(f"{'='*60}")

    results = {
        'datasets': {},
        'cross_dataset': {}
    }

    for dataset_path in dataset_paths:
        if dataset_path.exists():
            results['datasets'][dataset_path.name] = analyze_dataset(
                dataset_path, verbose,
                generate_html=True, generate_charts=True,
                run_compare_range=run_compare_range,
                use_agent_output=use_agent_output
            )
        else:
            print(f"\nWarning: Dataset not found: {dataset_path}")

    # Cross-dataset comparison
    if cross_dataset and len(results['datasets']) > 1:
        print(f"\n{'='*60}")
        print("Running cross-dataset comparison...")
        print(f"{'='*60}")

        cross_analyzer = CrossDatasetAnalyzer()
        cross_result = cross_analyzer.analyze({
            'datasets': results['datasets']
        })

        if cross_result.success:
            print(f"  - Cross-dataset comparison completed")
            print(f"  - Report: {cross_result.data.get('report_path', 'N/A')}")
            results['cross_dataset'] = cross_result.data
        else:
            print(f"  - Cross-dataset comparison failed: {cross_result.errors}")

    return results


def run_llm_analysis(corner_cases: List[dict], api_key: Optional[str] = None) -> dict:
    """
    Run LLM-based corner case analysis

    Args:
        corner_cases: List of corner cases to analyze
        api_key: Optional API key

    Returns:
        Dictionary with LLM analysis results
    """
    try:
        from analyzers.llm_analyzer import LLMCornerCaseAnalyzer

        analyzer = LLMCornerCaseAnalyzer({'api_key': api_key})
        result = analyzer.analyze({'corner_cases': corner_cases})

        if result.success:
            return result.data
        else:
            return {'error': result.errors}

    except ImportError:
        return {'error': 'LLM analyzer not available'}


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='Disassembler Analysis Agent - Analyze disassembler comparison data'
    )

    parser.add_argument(
        '-d', '--dataset',
        type=Path,
        help='Path to dataset directory (default: analyze all available datasets)'
    )

    parser.add_argument(
        '-o', '--output',
        type=Path,
        default=OUTPUT_DIR,
        help=f'Output directory (default: {OUTPUT_DIR})'
    )

    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )

    parser.add_argument(
        '--list-datasets',
        action='store_true',
        help='List available datasets and exit'
    )

    parser.add_argument(
        '--no-html',
        action='store_true',
        help='Skip HTML report generation'
    )

    parser.add_argument(
        '--no-charts',
        action='store_true',
        help='Skip chart generation'
    )

    parser.add_argument(
        '--cross-dataset',
        action='store_true',
        default=True,
        help='Enable cross-dataset comparison (default: enabled)'
    )

    parser.add_argument(
        '--no-cross-dataset',
        action='store_true',
        help='Disable cross-dataset comparison'
    )

    parser.add_argument(
        '--compare-range',
        action='store_true',
        help='Run CompareRangeAgent before statistical analysis'
    )

    parser.add_argument(
        '--use-agent-output',
        action='store_true',
        help='Use Final_Range_agent output instead of Final_Range'
    )

    args = parser.parse_args()

    print_banner()

    # Update output directory if specified
    if args.output:
        output_dir = Path(args.output)
        reports_dir = output_dir / 'reports'
        visualization_dir = output_dir / 'visualizations'
        output_dir.mkdir(parents=True, exist_ok=True)
        reports_dir.mkdir(parents=True, exist_ok=True)
        visualization_dir.mkdir(parents=True, exist_ok=True)
    else:
        output_dir = OUTPUT_DIR
        reports_dir = REPORTS_DIR
        visualization_dir = VISUALIZATION_DIR

    # List available datasets
    if args.list_datasets:
        print("\nAvailable datasets:")
        for path in DEFAULT_DATASET_PATHS:
            if path.exists():
                status = "✓"
            else:
                status = "✗"
            print(f"  {status} {path.name}: {path}")
        return 0

    # Run analysis
    cross_dataset = args.cross_dataset and not args.no_cross_dataset

    if args.dataset:
        if not args.dataset.exists():
            print(f"Error: Dataset not found: {args.dataset}")
            return 1
        results = analyze_dataset(
            args.dataset, args.verbose,
            generate_html=not args.no_html,
            generate_charts=not args.no_charts,
            run_compare_range=args.compare_range,
            use_agent_output=args.use_agent_output
        )
    else:
        # Analyze all available datasets
        available = [p for p in DEFAULT_DATASET_PATHS if p.exists()]
        if not available:
            print("No datasets found. Please specify a dataset path.")
            return 1
        results = analyze_multiple_datasets(available, args.verbose,
                                            cross_dataset=cross_dataset,
                                            run_compare_range=args.compare_range,
                                            use_agent_output=args.use_agent_output)

    # Print summary
    print("\n" + "="*60)
    print("ANALYSIS COMPLETE")
    print("="*60)

    if 'datasets' in results:
        for name, data in results['datasets'].items():
            print(f"\n{name}:")
            if data.get('compare_range'):
                cr_summary = data['compare_range'].get('summary', {})
                print(f"  - CompareRangeAgent:")
                print(f"    * Files processed: {cr_summary.get('total_files_processed', 0)}")
                print(f"    * Addresses processed: {cr_summary.get('total_addresses_processed', 0)}")
                print(f"    * Ranges generated: {cr_summary.get('total_ranges_generated', 0)}")
            if data.get('statistics'):
                summary = data['statistics'].get('summary', {})
                print(f"  - Binaries: {summary.get('total_binaries', 'N/A')}")
                print(f"  - Disagreement rate: {summary.get('disagreement_rate', 0):.2%}")
            if data.get('patterns'):
                pattern_summary = data['patterns'].get('summary', {})
                print(f"  - Patterns: {pattern_summary.get('total_patterns', 0)}")
                print(f"  - Corner cases: {pattern_summary.get('total_corner_cases', 0)}")
            if data.get('html_report'):
                print(f"  - HTML Report: {data['html_report']}")
            if data.get('visualizations'):
                print(f"  - Charts: {len(data['visualizations'])} generated")
    else:
        # Single dataset analysis
        name = args.dataset.name if args.dataset else 'unknown'
        data = results
        print(f"\n{name}:")
        if data.get('compare_range'):
            cr_summary = data['compare_range'].get('summary', {})
            print(f"  - CompareRangeAgent:")
            print(f"    * Files processed: {cr_summary.get('total_files_processed', 0)}")
            print(f"    * Addresses processed: {cr_summary.get('total_addresses_processed', 0)}")
            print(f"    * Ranges generated: {cr_summary.get('total_ranges_generated', 0)}")
        if data.get('statistics'):
            summary = data['statistics'].get('summary', {})
            print(f"  - Binaries: {summary.get('total_binaries', 'N/A')}")
            print(f"  - Disagreement rate: {summary.get('disagreement_rate', 0):.2%}")
        if data.get('patterns'):
            pattern_summary = data['patterns'].get('summary', {})
            print(f"  - Patterns: {pattern_summary.get('total_patterns', 0)}")
            print(f"  - Corner cases: {pattern_summary.get('total_corner_cases', 0)}")
        if data.get('html_report'):
            print(f"  - HTML Report: {data['html_report']}")
        if data.get('visualizations'):
            print(f"  - Charts: {len(data['visualizations'])} generated")

    if results.get('cross_dataset'):
        print(f"\nCross-dataset report: {results['cross_dataset'].get('report_path', 'N/A')}")

    print(f"\nReports saved to: {reports_dir}")
    print(f"Visualizations saved to: {visualization_dir}")

    return 0


if __name__ == '__main__':
    sys.exit(main())
