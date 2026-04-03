"""
Accuracy Analyzer

Computes accuracy metrics for disassemblers
"""
from pathlib import Path
from typing import Dict, List, Optional
from collections import defaultdict
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))


class AccuracyAnalyzer:
    """
    Analyzes disassembler accuracy based on agreement patterns

    When there's no ground truth, we use consensus as a proxy:
    - If majority agree, assume they're correct
    - Track how often each disassembler agrees with majority
    """

    def __init__(self):
        self.disassembler_stats = defaultdict(lambda: {
            'agree_with_majority': 0,
            'disagree_with_majority': 0,
            'total': 0
        })
        self.pairwise_stats = defaultdict(lambda: {
            'agree': 0,
            'disagree': 0
        })

    def process_entry(self, entry) -> None:
        """Process a single range entry"""
        disassemblers = entry.all_disassemblers

        # Find majority group
        if entry.agreements:
            majority = set(entry.agreements[0])  # Largest agreement group
        else:
            majority = disassemblers

        # Update per-disassembler stats
        for disasm in disassemblers:
            self.disassemblers[disasm]['total'] += 1
            if disasm in majority:
                self.disassemblers[disasm]['agree_with_majority'] += 1
            else:
                self.disassemblers[disasm]['disagree_with_majority'] += 1

        # Update pairwise stats
        self._update_pairwise(entry)

    def _update_pairwise(self, entry) -> None:
        """Update pairwise agreement statistics"""
        if not entry.agreements:
            return

        # All disassemblers in same agreement group agree with each other
        for group in entry.agreements:
            for i, d1 in enumerate(group):
                for d2 in group[i+1:]:
                    key = tuple(sorted([d1, d2]))
                    self.pairwise_stats[key]['agree'] += 1

        # Disagreements
        for left, right in entry.disagreements:
            for d1 in left:
                for d2 in right:
                    key = tuple(sorted([d1, d2]))
                    self.pairwise_stats[key]['disagree'] += 1

    def get_accuracy_rates(self) -> Dict[str, float]:
        """Get accuracy rate for each disassembler"""
        rates = {}
        for disasm, stats in self.disassemblers.items():
            if stats['total'] > 0:
                rates[disasm] = stats['agree_with_majority'] / stats['total']
        return rates

    def get_pairwise_rates(self) -> Dict[str, float]:
        """Get pairwise agreement rates"""
        rates = {}
        for pair, stats in self.pairwise_stats.items():
            total = stats['agree'] + stats['disagree']
            if total > 0:
                rates[f"{pair[0]}_{pair[1]}"] = stats['agree'] / total
        return rates

    def generate_report(self) -> str:
        """Generate accuracy report"""
        lines = ["Accuracy Analysis Report", "=" * 40, ""]

        lines.append("Per-Disassembler Accuracy (vs Majority):")
        rates = self.get_accuracy_rates()
        for disasm, rate in sorted(rates.items(), key=lambda x: x[1], reverse=True):
            lines.append(f"  {disasm}: {rate:.2%}")

        lines.append("")
        lines.append("Pairwise Agreement Rates:")
        pairwise = self.get_pairwise_rates()
        for pair, rate in sorted(pairwise.items(), key=lambda x: x[1], reverse=True)[:10]:
            lines.append(f"  {pair}: {rate:.2%}")

        return "\n".join(lines)
