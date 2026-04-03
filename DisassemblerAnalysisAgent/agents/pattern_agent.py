"""
Pattern Recognition Agent

Identifies patterns and corner cases in disassembler comparison data
"""
import re
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple, Set
from collections import defaultdict
from dataclasses import dataclass, field
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))
from agents.base_agent import BaseAgent, AgentResult
from config import AnalysisConfig


@dataclass
class PatternMatch:
    """Represents a detected pattern"""
    pattern_type: str
    addresses: List[str]
    source_file: str
    disassemblers_involved: List[str]
    description: str
    confidence: float
    raw_data: Dict = field(default_factory=dict)


@dataclass
class CornerCase:
    """Represents a corner case found"""
    case_type: str
    address: str
    source_file: str
    description: str
    involved_disassemblers: Dict[str, str]  # disasm -> output
    severity: str  # low, medium, high, critical
    notes: str = ""


class PatternAgent(BaseAgent):
    """
    Agent for pattern recognition and corner case detection

    Detects:
    - ML-based vs traditional disassembler disagreements
    - Inline data misidentification
    - Jump table handling differences
    - NOP sled handling
    - XMM instruction issues
    - Never-seen instruction handling
    - Code vs data disagreement patterns
    """

    def __init__(self, config: Optional[Dict] = None):
        super().__init__("PatternAgent", config)
        self.config = AnalysisConfig()
        self.patterns: List[PatternMatch] = []
        self.corner_cases: List[CornerCase] = []

    def analyze(self, data: Any) -> AgentResult:
        """
        Perform pattern analysis

        Args:
            data: Can be:
                - List of RangeEntry objects
                - List of CompareEntry objects
                - Dict with 'range_entries' and/or 'compare_entries'
                - pandas DataFrame

        Returns:
            AgentResult with pattern analysis
        """
        self.start()

        try:
            results = {
                'patterns': [],
                'corner_cases': [],
                'summary': {}
            }

            # Handle different input types
            if isinstance(data, dict):
                if 'range_entries' in data:
                    self._analyze_range_entries(data['range_entries'])
                if 'compare_entries' in data:
                    self._analyze_compare_entries(data['compare_entries'])
                if 'dataframe' in data:
                    self._analyze_dataframe(data['dataframe'])
            elif hasattr(data, 'iterrows'):  # pandas DataFrame
                self._analyze_dataframe(data)
            elif isinstance(data, list):
                # Check if it's range entries or compare entries
                if data and hasattr(data[0], 'disagreements'):
                    self._analyze_range_entries(data)
                elif data and hasattr(data[0], 'disassembler_outputs'):
                    self._analyze_compare_entries(data)

            # Compile results
            results['patterns'] = [self._pattern_to_dict(p) for p in self.patterns]
            results['corner_cases'] = [self._corner_case_to_dict(c) for c in self.corner_cases]
            results['summary'] = self._generate_summary()

            self.finish()
            return self.create_result(
                success=True,
                data=results,
                metadata={
                    'execution_time': self.get_execution_time(),
                    'patterns_found': len(self.patterns),
                    'corner_cases_found': len(self.corner_cases)
                }
            )

        except Exception as e:
            self.finish()
            return self.create_result(
                success=False,
                errors=[str(e)]
            )

    def _analyze_range_entries(self, entries: List) -> None:
        """Analyze range entries for patterns"""
        for entry in entries:
            self._check_ml_vs_traditional(entry)
            self._check_single_outlier(entry)
            self._check_comment_patterns(entry)
            self._check_address_patterns(entry)

    def _analyze_compare_entries(self, entries: List) -> None:
        """Analyze compare entries for detailed patterns"""
        for entry in entries:
            self._check_instruction_patterns(entry)
            self._check_disasm_output_patterns(entry)

    def _analyze_dataframe(self, df) -> None:
        """Analyze pandas DataFrame for patterns"""
        # Group by disagreement type
        if 'disagreement_type' in df.columns:
            for dtype in df['disagreement_type'].unique():
                subset = df[df['disagreement_type'] == dtype]
                if len(subset) >= self.config.min_support:
                    self.patterns.append(PatternMatch(
                        pattern_type='disagreement_category',
                        addresses=list(subset['start_addr'].head(10)),
                        source_file='aggregate',
                        disassemblers_involved=['all'],
                        description=f"{dtype}: {len(subset)} occurrences",
                        confidence=1.0,
                        raw_data={'count': len(subset), 'type': dtype}
                    ))

    def _check_ml_vs_traditional(self, entry) -> None:
        """Check for ML-based vs traditional disassembler disagreement"""
        if not entry.disagreements:
            return

        ml_disassemblers = {'Tady', 'Disa'}
        traditional = {'IDA', 'Objdump', 'Ghidra', 'BinaryNinja'}

        for left, right in entry.disagreements:
            left_set = set(left)
            right_set = set(right)

            # ML vs traditional pattern
            if (left_set.issubset(ml_disassemblers) and right_set.issubset(traditional)) or \
               (right_set.issubset(ml_disassemblers) and left_set.issubset(traditional)):

                self.patterns.append(PatternMatch(
                    pattern_type='ml_vs_traditional',
                    addresses=[entry.start_addr] + ([entry.end_addr] if entry.end_addr else []),
                    source_file=entry.source_file,
                    disassemblers_involved=list(left_set | right_set),
                    description=f"ML-based ({left_set | right_set & ml_disassemblers}) vs Traditional ({left_set | right_set & traditional})",
                    confidence=0.9,
                    raw_data={'left': left, 'right': right, 'raw_line': entry.raw_line}
                ))

                # This is a potential corner case
                self.corner_cases.append(CornerCase(
                    case_type='ml_traditional_disagreement',
                    address=entry.start_addr,
                    source_file=entry.source_file,
                    description=f"ML and traditional disassemblers disagree on code interpretation",
                    involved_disassemblers={d: 'disagreement' for d in (left_set | right_set)},
                    severity='medium'
                ))

    def _check_single_outlier(self, entry) -> None:
        """Check for single disassembler outlier patterns"""
        if not entry.disagreements:
            return

        for left, right in entry.disagreements:
            # Single disassembler on one side
            if len(left) == 1 and len(right) > 1:
                outlier = left[0]
                majority = right
                self._record_outlier(entry, outlier, majority)
            elif len(right) == 1 and len(left) > 1:
                outlier = right[0]
                majority = left
                self._record_outlier(entry, outlier, majority)

    def _record_outlier(self, entry, outlier: str, majority: List[str]) -> None:
        """Record a single outlier pattern"""
        self.patterns.append(PatternMatch(
            pattern_type='single_outlier',
            addresses=[entry.start_addr],
            source_file=entry.source_file,
            disassemblers_involved=[outlier] + list(majority),
            description=f"{outlier} disagrees with {len(majority)} other disassemblers",
            confidence=0.8,
            raw_data={'outlier': outlier, 'majority': majority}
        ))

        # Determine severity based on which disassembler is the outlier
        severity = 'low'
        if outlier in {'IDA', 'Objdump'}:  # Traditional tools as outlier is significant
            severity = 'medium'
        elif outlier in {'Tady', 'Disa'}:  # ML tools as outlier is expected
            severity = 'low'

        self.corner_cases.append(CornerCase(
            case_type='single_outlier',
            address=entry.start_addr,
            source_file=entry.source_file,
            description=f"{outlier} is the outlier against {', '.join(majority)}",
            involved_disassemblers={outlier: 'outlier', **{m: 'majority' for m in majority}},
            severity=severity
        ))

    def _check_comment_patterns(self, entry) -> None:
        """Check comment for known patterns"""
        if not entry.comment:
            return

        comment_lower = entry.comment.lower()

        # Inline data pattern
        if 'inline data' in comment_lower or 'data' in comment_lower:
            self.corner_cases.append(CornerCase(
                case_type='inline_data',
                address=entry.start_addr,
                source_file=entry.source_file,
                description=f"Inline data region: {entry.comment}",
                involved_disassemblers={d: 'involved' for d in entry.all_disassemblers},
                severity='high',
                notes="Inline data is a common source of disassembly errors"
            ))

        # Jump table pattern
        if 'jump table' in comment_lower or 'jump' in comment_lower:
            self.corner_cases.append(CornerCase(
                case_type='jump_table',
                address=entry.start_addr,
                source_file=entry.source_file,
                description=f"Jump table region: {entry.comment}",
                involved_disassemblers={d: 'involved' for d in entry.all_disassemblers},
                severity='medium'
            ))

        # NOP pattern
        if 'nop' in comment_lower:
            self.patterns.append(PatternMatch(
                pattern_type='nop_handling',
                addresses=[entry.start_addr],
                source_file=entry.source_file,
                disassemblers_involved=list(entry.all_disassemblers),
                description=f"NOP handling difference: {entry.comment}",
                confidence=0.7
            ))

        # Padding pattern
        if 'padding' in comment_lower or entry.comment.strip() == 'cc':
            pass  # Padding is expected, not a corner case

    def _check_address_patterns(self, entry) -> None:
        """Check for address-based patterns"""
        # Check for large address ranges (potential data regions)
        if entry.end_addr:
            try:
                start = int(entry.start_addr, 16)
                end = int(entry.end_addr, 16)
                size = end - start

                if size > 100:  # Large range
                    self.patterns.append(PatternMatch(
                        pattern_type='large_range',
                        addresses=[entry.start_addr, entry.end_addr],
                        source_file=entry.source_file,
                        disassemblers_involved=list(entry.all_disassemblers),
                        description=f"Large address range ({size} bytes) with potential disagreement",
                        confidence=0.6,
                        raw_data={'size': size}
                    ))
            except ValueError:
                pass

    def _check_instruction_patterns(self, entry) -> None:
        """Check instruction bytes for patterns"""
        # This would require access to the raw instruction bytes
        # Can be extended when compare entry data is available
        pass

    def _check_disasm_output_patterns(self, entry) -> None:
        """Check disassembler output patterns"""
        if not hasattr(entry, 'disassembler_outputs'):
            return

        outputs = entry.disassembler_outputs

        # Check for Tady/Disa placeholder outputs
        for disasm in ['Tady', 'Disa']:
            if disasm in outputs:
                output = outputs[disasm]
                if f'<{disasm} Address>' in output:
                    # ML disassembler couldn't decode
                    pass  # Expected behavior

        # Check for (bad) markers from objdump
        if 'Objdump' in outputs:
            if '(bad)' in outputs['Objdump']:
                self.corner_cases.append(CornerCase(
                    case_type='objdump_cannot_decode',
                    address=entry.start_addr,
                    source_file=entry.source_file if hasattr(entry, 'source_file') else 'unknown',
                    description="Objdump cannot decode instruction at this address",
                    involved_disassemblers={'Objdump': 'failed', 'others': 'may_succeed'},
                    severity='high',
                    notes="When objdump fails but others succeed, it's likely a valid instruction edge case"
                ))

    def _pattern_to_dict(self, pattern: PatternMatch) -> Dict:
        """Convert PatternMatch to dictionary"""
        return {
            'pattern_type': pattern.pattern_type,
            'address_count': len(pattern.addresses),
            'sample_addresses': pattern.addresses[:5],
            'source_file': pattern.source_file,
            'disassemblers_involved': pattern.disassemblers_involved,
            'description': pattern.description,
            'confidence': pattern.confidence
        }

    def _corner_case_to_dict(self, case: CornerCase) -> Dict:
        """Convert CornerCase to dictionary"""
        return {
            'case_type': case.case_type,
            'address': case.address,
            'source_file': case.source_file,
            'description': case.description,
            'involved_disassemblers': case.involved_disassemblers,
            'severity': case.severity,
            'notes': case.notes
        }

    def _generate_summary(self) -> Dict:
        """Generate summary of pattern analysis"""
        pattern_counts = defaultdict(int)
        case_counts = defaultdict(int)
        severity_counts = defaultdict(int)

        for p in self.patterns:
            pattern_counts[p.pattern_type] += 1

        for c in self.corner_cases:
            case_counts[c.case_type] += 1
            severity_counts[c.severity] += 1

        return {
            'total_patterns': len(self.patterns),
            'pattern_breakdown': dict(pattern_counts),
            'total_corner_cases': len(self.corner_cases),
            'corner_case_breakdown': dict(case_counts),
            'severity_breakdown': dict(severity_counts)
        }

    def get_patterns_by_type(self, pattern_type: str) -> List[PatternMatch]:
        """Get all patterns of a specific type"""
        return [p for p in self.patterns if p.pattern_type == pattern_type]

    def get_corner_cases_by_severity(self, min_severity: str = 'medium') -> List[CornerCase]:
        """Get corner cases at or above a severity level"""
        severity_order = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}
        min_level = severity_order.get(min_severity, 1)

        return [c for c in self.corner_cases
                if severity_order.get(c.severity, 0) >= min_level]

    def get_disassembler_error_profile(self, disassembler: str) -> Dict:
        """Get error profile for a specific disassembler"""
        profile = {
            'as_outlier': 0,
            'in_ml_group': 0,
            'in_traditional_group': 0,
            'corner_cases': defaultdict(int)
        }

        ml_disassemblers = {'Tady', 'Disa'}
        traditional = {'IDA', 'Objdump', 'Ghidra', 'BinaryNinja'}

        for p in self.patterns:
            if disassembler in p.disassemblers_involved:
                if p.pattern_type == 'single_outlier':
                    if p.disassemblers_involved[0] == disassembler:
                        profile['as_outlier'] += 1

                if disassembler in ml_disassemblers:
                    profile['in_ml_group'] += 1
                elif disassembler in traditional:
                    profile['in_traditional_group'] += 1

        for c in self.corner_cases:
            if disassembler in c.involved_disassemblers:
                profile['corner_cases'][c.case_type] += 1

        profile['corner_cases'] = dict(profile['corner_cases'])
        return profile
