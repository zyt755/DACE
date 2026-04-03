"""
Corner Case Analyzer

Deep analysis of corner cases and edge cases
"""
from pathlib import Path
from typing import Dict, List, Optional, Set
from collections import defaultdict
from dataclasses import dataclass
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))


@dataclass
class CornerCaseReport:
    """Report for a specific corner case type"""
    case_type: str
    occurrences: int
    affected_addresses: List[str]
    affected_binaries: Set[str]
    disassembler_impact: Dict[str, int]
    description: str
    recommendations: List[str]


class CornerCaseAnalyzer:
    """
    Analyzes corner cases in disassembler output

    Focus areas:
    1. Inline data misidentification
    2. Jump table handling
    3. NOP sled variations
    4. XMM instruction support
    5. Never-seen instructions
    6. Alignment padding
    """

    CORNER_CASE_TYPES = {
        'inline_data': {
            'keywords': ['inline data', 'data region', 'embedded data'],
            'severity': 'high',
            'description': 'Disassemblers incorrectly treating data as code or vice versa'
        },
        'jump_table': {
            'keywords': ['jump table', 'switch statement', 'indirect jump'],
            'severity': 'medium',
            'description': 'Different handling of jump tables and switch statements'
        },
        'nop_sled': {
            'keywords': ['nop', 'alignment', 'padding'],
            'severity': 'low',
            'description': 'Variations in NOP instruction recognition'
        },
        'xmm_instructions': {
            'keywords': ['xmm', 'sse', 'avx', 'vector'],
            'severity': 'medium',
            'description': 'SSE/AVX vector instruction handling differences'
        },
        'never_seen': {
            'keywords': ['never seen', 'unknown instruction'],
            'severity': 'high',
            'description': 'ML models failing on unseen instruction patterns'
        },
        'code_vs_data': {
            'keywords': ['code', 'data', 'classification'],
            'severity': 'high',
            'description': 'Fundamental code vs data classification disagreements'
        }
    }

    def __init__(self):
        self.cases = defaultdict(list)
        self.address_to_case = {}

    def analyze_entries(self, entries: List) -> Dict[str, CornerCaseReport]:
        """Analyze a list of range entries for corner cases"""

        for entry in entries:
            self._categorize_entry(entry)

        return self._generate_reports()

    def _categorize_entry(self, entry) -> None:
        """Categorize an entry into corner case types"""
        comment_lower = entry.comment.lower() if entry.comment else ''

        matched_types = []

        for case_type, info in self.CORNER_CASE_TYPES.items():
            for keyword in info['keywords']:
                if keyword.lower() in comment_lower:
                    matched_types.append(case_type)
                    break

        # Check for disagreement-based patterns
        if entry.disagreements:
            ml_disassemblers = {'Tady', 'Disa'}
            traditional = {'IDA', 'Objdump', 'Ghidra', 'BinaryNinja'}

            for left, right in entry.disagreements:
                left_set = set(left)
                right_set = set(right)

                # ML vs traditional
                if (left_set.issubset(ml_disassemblers) and right_set.issubset(traditional)) or \
                   (right_set.issubset(ml_disassemblers) and left_set.issubset(traditional)):
                    if 'ml_vs_traditional' not in matched_types:
                        matched_types.append('ml_vs_traditional')

                # Single outlier
                if len(left_set) == 1 or len(right_set) == 1:
                    if 'single_outlier' not in matched_types:
                        matched_types.append('single_outlier')

        # Record the case
        for case_type in matched_types:
            self.cases[case_type].append(entry)
            self.address_to_case[entry.start_addr] = case_type

    def _generate_reports(self) -> Dict[str, CornerCaseReport]:
        """Generate reports for each corner case type"""
        reports = {}

        for case_type, entries in self.cases.items():
            affected_binaries = set(e.source_file for e in entries)
            affected_addresses = [e.start_addr for e in entries]

            # Calculate disassembler impact
            disasm_impact = defaultdict(int)
            for entry in entries:
                for disasm in entry.all_disassemblers:
                    disasm_impact[disasm] += 1

            info = self.CORNER_CASE_TYPES.get(case_type, {
                'description': f'Corner case: {case_type}',
                'severity': 'unknown'
            })

            reports[case_type] = CornerCaseReport(
                case_type=case_type,
                occurrences=len(entries),
                affected_addresses=affected_addresses[:20],  # Sample
                affected_binaries=affected_binaries,
                disassembler_impact=dict(disasm_impact),
                description=info.get('description', ''),
                recommendations=self._get_recommendations(case_type)
            )

        return reports

    def _get_recommendations(self, case_type: str) -> List[str]:
        """Get recommendations for handling a corner case type"""
        recommendations = {
            'inline_data': [
                'Use conservative code/data classification in ambiguous regions',
                'Cross-reference with multiple disassemblers',
                'Consider using type information from debug symbols if available'
            ],
            'jump_table': [
                'Manually verify jump table targets',
                'Use function boundary analysis to validate',
                'Consider control flow graph consistency'
            ],
            'nop_sled': [
                'Generally low impact - can be safely ignored for most analyses',
                'Verify function prologue/epilogue recognition'
            ],
            'xmm_instructions': [
                'Ensure disassembler supports target instruction set extensions',
                'Verify instruction length calculation for SIMD instructions'
            ],
            'never_seen': [
                'ML-based disassemblers need retraining on newer instruction patterns',
                'Fallback to traditional disassemblers for unknown patterns'
            ],
            'ml_vs_traditional': [
                'Investigate specific disagreements for training data improvement',
                'Use ensemble approach combining both types',
                'Traditional disassemblers likely more reliable for edge cases'
            ],
            'single_outlier': [
                'Investigate why single disassembler differs',
                'Check if outlier is ML-based or traditional',
                'May indicate bug in outlier disassembler'
            ]
        }

        return recommendations.get(case_type, ['No specific recommendations'])

    def get_summary(self) -> Dict:
        """Get summary of all corner cases"""
        return {
            'total_cases': sum(len(entries) for entries in self.cases.values()),
            'case_types': {k: len(v) for k, v in self.cases.items()},
            'most_common': max(self.cases.items(), key=lambda x: len(x[1]))[0] if self.cases else None
        }
