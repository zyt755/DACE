"""
Chart Generator for Disassembler Analysis Agent

Generates SVG-based charts for visualization without external dependencies
"""
import sys
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))
from config import VISUALIZATION_DIR


class ChartGenerator:
    """
    Generate SVG-based charts for disassembler analysis visualization

    Generates:
    - Bar charts for disassembler comparison
    - Pie charts for agreement distribution
    - Line charts for accuracy trends
    """

    # Color palette
    COLORS = {
        'blue': '#3B82F6',
        'green': '#10B981',
        'red': '#EF4444',
        'yellow': '#F59E0B',
        'purple': '#8B5CF6',
        'orange': '#F97316',
        'gray': '#6B7280',
        'slate': '#64748B',
    }

    DISASSEMBLER_COLORS = {
        'IDA': COLORS['blue'],
        'Objdump': COLORS['green'],
        'Ghidra': COLORS['red'],
        'BinaryNinja': COLORS['yellow'],
        'Tady': COLORS['purple'],
        'Disa': COLORS['orange'],
    }

    def __init__(self, output_dir: Optional[Path] = None):
        self.output_dir = output_dir or VISUALIZATION_DIR
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate_bar_chart(self, data: Dict[str, float], title: str,
                           y_label: str = "Percentage",
                           color: Optional[str] = None,
                           filename: Optional[str] = None) -> Path:
        """
        Generate a horizontal bar chart

        Args:
            data: Dict of label -> value (0-100 scale)
            title: Chart title
            y_label: Y-axis label
            color: Bar color (default: blue gradient)
            filename: Output filename (default: auto-generated)

        Returns:
            Path to generated SVG file
        """
        # Handle empty data
        if not data:
            data = {'No Data': 0}

        # Sort data by value
        sorted_items = sorted(data.items(), key=lambda x: x[1], reverse=True)
        labels = [item[0] for item in sorted_items]
        values = [item[1] for item in sorted_items]

        # Handle case with no valid data
        if not labels:
            labels = ['No Data']
            values = [0]

        # Chart dimensions
        width = 800
        height = 400
        margin = {'top': 60, 'right': 40, 'bottom': 40, 'left': 150}
        chart_width = width - margin['left'] - margin['right']
        chart_height = height - margin['top'] - margin['bottom']

        # Calculate bar dimensions
        bar_height = min(30, max(20, chart_height / len(labels) - 4))
        bar_gap = 4

        # Generate SVG
        svg_lines = []
        svg_lines.append(f'<?xml version="1.0" encoding="UTF-8"?>')
        svg_lines.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}">')

        # Add styles
        svg_lines.append('<defs>')
        svg_lines.append(f'''<linearGradient id="barGradient" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" style="stop-color:{color or self.COLORS['blue']};stop-opacity:1" />
            <stop offset="100%" style="stop-color:{self.COLORS['purple']};stop-opacity:1" />
        </linearGradient>''')
        svg_lines.append('</defs>')

        svg_lines.append(f'<text x="{width/2}" y="30" text-anchor="middle" font-size="18" font-weight="bold">{title}</text>')

        # Y-axis
        svg_lines.append(f'<line x1="{margin["left"]}" y1="{margin["top"]}" x2="{margin["left"]}" y2="{height - margin["bottom"]}" stroke="#ccc" stroke-width="1"/>')

        # X-axis
        svg_lines.append(f'<line x1="{margin["left"]}" y1="{height - margin["bottom"]}" x2="{width - margin["right"]}" y2="{height - margin["bottom"]}" stroke="#ccc" stroke-width="1"/>')

        # X-axis labels (0%, 25%, 50%, 75%, 100%)
        for pct in [0, 25, 50, 75, 100]:
            x = margin['left'] + (pct / 100) * chart_width
            svg_lines.append(f'<text x="{x}" y="{height - margin["bottom"] + 20}" text-anchor="middle" font-size="12" fill="#666">{pct}%</text>')
            svg_lines.append(f'<line x1="{x}" y1="{margin["top"]}" x2="{x}" y2="{height - margin["bottom"]}" stroke="#eee" stroke-width="1"/>')

        # Bars
        for i, (label, value) in enumerate(zip(labels, values)):
            y = margin['top'] + i * (bar_height + bar_gap)
            bar_width = (value / 100) * chart_width if max(values) > 0 else 0

            # Bar
            svg_lines.append(f'<rect x="{margin["left"]}" y="{y}" width="{bar_width}" height="{bar_height}" fill="url(#barGradient)" rx="2"/>')

            # Label
            svg_lines.append(f'<text x="{margin["left"] - 10}" y="{y + bar_height/2}" text-anchor="end" font-size="13" dominant-baseline="middle">{label}</text>')

            # Value
            if bar_width > 50:
                svg_lines.append(f'<text x="{margin["left"] + bar_width + 5}" y="{y + bar_height/2}" font-size="12" dominant-baseline="middle">{value:.2f}%</text>')

        svg_lines.append('</svg>')

        # Write to file
        if filename is None:
            filename = f"bar_chart_{datetime.now().strftime('%Y%m%d_%H%M%S')}.svg"

        path = self.output_dir / filename
        with open(path, 'w') as f:
            f.write('\n'.join(svg_lines))

        return path

    def generate_disassembler_ranking(self, disassembler_stats: Dict[str, Dict],
                                       filename: Optional[str] = None) -> Path:
        """
        Generate disassembler ranking chart

        Args:
            disassembler_stats: Dict of disassembler -> {agreement_rate, ...}
            filename: Output filename

        Returns:
            Path to generated SVG file
        """
        # Extract agreement rates
        data = {}
        for disasm, stats in disassembler_stats.items():
            if isinstance(stats, dict) and 'agreement_rate' in stats:
                data[disasm] = stats['agreement_rate'] * 100
            elif isinstance(stats, (int, float)):
                data[disasm] = stats * 100

        return self.generate_bar_chart(
            data,
            "Disassembler Ranking (Agreement with Majority)",
            "Agreement Rate (%)",
            filename=filename or "disassembler_ranking.svg"
        )

    def generate_pie_chart(self, data: Dict[str, float], title: str,
                           filename: Optional[str] = None) -> Path:
        """
        Generate a pie chart

        Args:
            data: Dict of label -> value
            title: Chart title
            filename: Output filename

        Returns:
            Path to generated SVG file
        """
        # Handle empty data
        if not data:
            data = {'No Data': 1}

        total = sum(data.values())
        if total == 0:
            total = 1  # Avoid division by zero

        # Chart dimensions
        width = 500
        height = 400
        margin = {'top': 60, 'right': 200, 'bottom': 40, 'left': 20}
        center_x = margin['left'] + 150
        center_y = (height - margin['top'] - margin['bottom']) / 2 + margin['top']
        radius = min(150, (height - margin['top'] - margin['bottom']) / 2)

        svg_lines = []
        svg_lines.append(f'<?xml version="1.0" encoding="UTF-8"?>')
        svg_lines.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}">')

        svg_lines.append(f'<text x="{width/2}" y="30" text-anchor="middle" font-size="18" font-weight="bold">{title}</text>')

        # Generate pie slices
        colors = list(self.COLORS.values())
        start_angle = -90  # Start from top

        legend_y = margin['top']

        for i, (label, value) in enumerate(data.items()):
            percentage = (value / total) * 100
            angle = (value / total) * 360

            # Calculate arc
            start_rad = start_angle * 3.14159 / 180
            end_rad = (start_angle + angle) * 3.14159 / 180

            x1 = center_x + radius * (0 if angle >= 360 else (1 if start_rad == -90 * 3.14159 / 180 else 0))
            y1 = center_y + radius * (-1 if angle >= 360 else 0)

            if angle >= 360:
                # Full circle
                svg_lines.append(f'<circle cx="{center_x}" cy="{center_y}" r="{radius}" fill="{colors[i % len(colors)]}"/>')
            else:
                x1 = center_x + radius * (0 if start_angle == -90 else (1 if start_angle == 0 else (0 if start_angle == 90 else -1)))
                y1 = center_y + radius * (1 if start_angle == 0 else (0 if start_angle == 90 else (-1 if start_angle == 180 else 0)))

                x1 = center_x + radius * math.cos(start_rad)
                y1 = center_y + radius * math.sin(start_rad)
                x2 = center_x + radius * math.cos(end_rad)
                y2 = center_y + radius * math.sin(end_rad)

                large_arc = 1 if angle > 180 else 0

                svg_lines.append(f'<path d="M {center_x} {center_y} L {x1} {y1} A {radius} {radius} 0 {large_arc} 1 {x2} {y2} Z" fill="{colors[i % len(colors)]}"/>')

            # Legend
            legend_x = center_x + radius + 20
            svg_lines.append(f'<rect x="{legend_x}" y="{legend_y}" width="15" height="15" fill="{colors[i % len(colors)]}"/>')
            svg_lines.append(f'<text x="{legend_x + 20}" y="{legend_y + 12}" font-size="12">{label}: {percentage:.1f}% ({int(value)})</text>')
            legend_y += 25

            start_angle += angle

        svg_lines.append('</svg>')

        if filename is None:
            filename = f"pie_chart_{datetime.now().strftime('%Y%m%d_%H%M%S')}.svg"

        path = self.output_dir / filename
        with open(path, 'w') as f:
            f.write('\n'.join(svg_lines))

        return path

    def generate_comparison_chart(self, pairwise_data: Dict[str, Dict],
                                   filename: Optional[str] = None) -> Path:
        """
        Generate pairwise comparison chart

        Args:
            pairwise_data: Dict of pair -> {mean, std, min, max}
            filename: Output filename

        Returns:
            Path to generated SVG file
        """
        # Extract mean values
        data = {pair: stats.get('mean', 0) for pair, stats in pairwise_data.items()}

        return self.generate_bar_chart(
            data,
            "Pairwise Disassembler Agreement",
            "Agreement Rate (%)",
            filename=filename or "pairwise_comparison.svg"
        )

    def generate_all_visualizations(self, analysis_data: Dict) -> List[Path]:
        """
        Generate all visualizations from analysis data

        Args:
            analysis_data: Complete analysis results
                - For statistics: can be either stats_result.data (flat) or {'data': {...}} (nested)
                - For patterns: can be either pattern_result.data (flat) or {'data': {...}} (nested)

        Returns:
            List of generated file paths
        """
        generated = []

        # Disassembler ranking
        if 'statistics' in analysis_data and analysis_data['statistics']:
            stats_data = analysis_data['statistics']

            # Handle both flat and nested structures
            if 'data' in stats_data and isinstance(stats_data['data'], dict):
                stats_data = stats_data['data']

            if 'disassembler_stats' in stats_data:
                path = self.generate_disassembler_ranking(
                    stats_data['disassembler_stats'],
                    "disassembler_ranking.svg"
                )
                generated.append(path)

            if 'aggregate' in stats_data:
                path = self.generate_comparison_chart(
                    stats_data['aggregate'],
                    "pairwise_agreement.svg"
                )
                generated.append(path)

        # Pattern distribution
        if 'patterns' in analysis_data and analysis_data['patterns']:
            pattern_data = analysis_data['patterns']

            # Handle both flat and nested structures
            if 'data' in pattern_data and isinstance(pattern_data['data'], dict):
                pattern_data = pattern_data['data']

            if 'summary' in pattern_data and 'pattern_breakdown' in pattern_data['summary']:
                path = self.generate_pie_chart(
                    pattern_data['summary']['pattern_breakdown'],
                    "Pattern Type Distribution",
                    "pattern_distribution.svg"
                )
                generated.append(path)

        return generated


# Need to import math for pie chart calculations
import math
