"""
LLM-based Corner Case Analyzer

Uses Claude API to analyze and validate corner cases in disassembler output
"""
import sys
import json
from pathlib import Path
from typing import Dict, List, Optional, Any
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))
from agents.base_agent import BaseAgent, AgentResult


class LLMCornerCaseAnalyzer(BaseAgent):
    """
    Agent for analyzing corner cases using LLM

    Uses Claude API to:
    - Validate if a corner case is a true positive
    - Classify the type of disagreement
    - Provide detailed analysis of the root cause
    """

    def __init__(self, config: Optional[Dict] = None):
        super().__init__("LLMCornerCaseAnalyzer", config)
        self.model = config.get('model', 'claude-sonnet-4-6') if config else 'claude-sonnet-4-6'
        self.api_key = config.get('api_key') if config else None
        self.max_cases = config.get('max_cases', 100) if config else 100

    def analyze(self, data: Any) -> AgentResult:
        """
        Analyze corner cases using LLM

        Args:
            data: Dict containing:
                - corner_cases: List of corner cases to analyze
                - compare_entries: Raw comparison data for context
                - api_key: Optional API key override

        Returns:
            AgentResult with analyzed corner cases
        """
        self.start()

        try:
            corner_cases = data.get('corner_cases', [])
            compare_entries = data.get('compare_entries', {})
            api_key = data.get('api_key', self.api_key)

            if not corner_cases:
                self.finish()
                return self.create_result(
                    success=True,
                    data={'analyzed_cases': [], 'summary': {}},
                    metadata={'message': 'No corner cases to analyze'}
                )

            # Limit number of cases to analyze
            corner_cases = corner_cases[:self.max_cases]

            # Analyze each corner case
            analyzed_cases = []
            for case in corner_cases:
                analyzed = self._analyze_case(case, compare_entries, api_key)
                if analyzed:
                    analyzed_cases.append(analyzed)

            # Generate summary
            summary = self._generate_summary(analyzed_cases)

            self.finish()
            return self.create_result(
                success=True,
                data={
                    'analyzed_cases': analyzed_cases,
                    'summary': summary
                },
                metadata={
                    'total_analyzed': len(analyzed_cases),
                    'execution_time': self.get_execution_time()
                }
            )

        except Exception as e:
            self.finish()
            return self.create_result(
                success=False,
                errors=[str(e)]
            )

    def _analyze_case(self, case: Dict, compare_entries: Dict,
                      api_key: Optional[str]) -> Optional[Dict]:
        """Analyze a single corner case using LLM"""

        # Build prompt for LLM
        prompt = self._build_analysis_prompt(case, compare_entries)

        # Call LLM (using subprocess to call Claude CLI)
        try:
            import subprocess
            import os

            # Prepare the prompt file
            prompt_file = Path('/tmp/llm_prompt_' + str(datetime.now().timestamp()) + '.txt')
            with open(prompt_file, 'w') as f:
                f.write(prompt)

            # Build Claude CLI command
            env = os.environ.copy()
            if api_key:
                env['ANTHROPIC_API_KEY'] = api_key

            cmd = [
                'claude',
                '-p', prompt,
                '--model', self.model,
                '--max-tokens', '1000'
            ]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                env=env,
                timeout=60
            )

            # Clean up
            prompt_file.unlink(missing_ok=True)

            if result.returncode == 0:
                analysis = self._parse_llm_response(result.stdout, case)
                return analysis
            else:
                # LLM call failed, return original case with error note
                case['llm_error'] = result.stderr
                case['llm_analyzed'] = False
                return case

        except subprocess.TimeoutExpired:
            case['llm_error'] = 'Timeout'
            case['llm_analyzed'] = False
            return case
        except FileNotFoundError:
            # Claude CLI not available, skip LLM analysis
            case['llm_error'] = 'Claude CLI not available'
            case['llm_analyzed'] = False
            return case
        except Exception as e:
            case['llm_error'] = str(e)
            case['llm_analyzed'] = False
            return case

    def _build_analysis_prompt(self, case: Dict, compare_entries: Dict) -> str:
        """Build prompt for LLM analysis"""

        case_type = case.get('case_type', 'Unknown')
        address = case.get('address', 'N/A')
        source_file = case.get('source_file', 'N/A')
        description = case.get('description', '')
        disassemblers = case.get('disassemblers_disagreeing', [])

        # Get context from compare entries if available
        context = ''
        if source_file in compare_entries:
            entries = compare_entries[source_file]
            for entry in entries[:5]:  # Limit context
                header = entry.get('header', {})
                if header.get('start_addr', '') == address:
                    disasm_outputs = entry.get('disassemblers', {})
                    for disasm, output in disasm_outputs.items():
                        context += f"\n{disasm}:\n{output[:200]}"

        prompt = f"""You are an expert in disassembly and binary analysis. Analyze the following corner case from a disassembler comparison project.

**Corner Case Information:**
- Type: {case_type}
- Address: {address}
- Source File: {source_file}
- Description: {description}
- Disassemblers Disagreeing: {', '.join(disassemblers)}

**Context from Compare Data:**
{context if context else 'No additional context available'}

**Task:**
Please analyze this corner case and provide:

1. **Classification**: Is this a true disagreement or a false positive? (true_positive/false_positive)
2. **Root Cause**: What is the likely root cause of this disagreement?
3. **Severity**: Rate the severity (critical/high/medium/low)
4. **Recommendation**: What action should be taken?

Format your response as JSON:
{{
    "classification": "true_positive" or "false_positive",
    "root_cause": "brief explanation",
    "severity": "critical/high/medium/low",
    "confidence": 0.0-1.0,
    "recommendation": "action to take",
    "detailed_analysis": "longer explanation"
}}

Respond ONLY with the JSON object, no other text."""

        return prompt

    def _parse_llm_response(self, response: str, original_case: Dict) -> Dict:
        """Parse LLM response and merge with original case"""

        # Try to extract JSON from response
        import re
        json_match = re.search(r'\{.*\}', response, re.DOTALL)

        if json_match:
            try:
                analysis = json.loads(json_match.group())
                return {
                    **original_case,
                    'llm_analysis': analysis,
                    'llm_analyzed': True
                }
            except json.JSONDecodeError:
                pass

        # Fallback: return response as text analysis
        return {
            **original_case,
            'llm_analysis': {
                'raw_response': response,
                'classification': 'unknown',
                'severity': 'medium'
            },
            'llm_analyzed': True
        }

    def _generate_summary(self, analyzed_cases: List[Dict]) -> Dict:
        """Generate summary of LLM analysis"""

        total = len(analyzed_cases)
        true_positives = sum(1 for c in analyzed_cases
                           if c.get('llm_analysis', {}).get('classification') == 'true_positive')
        false_positives = sum(1 for c in analyzed_cases
                            if c.get('llm_analysis', {}).get('classification') == 'false_positive')

        severity_counts = {}
        for case in analyzed_cases:
            sev = case.get('llm_analysis', {}).get('severity', 'unknown')
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        avg_confidence = sum(
            c.get('llm_analysis', {}).get('confidence', 0)
            for c in analyzed_cases
        ) / total if total > 0 else 0

        return {
            'total_analyzed': total,
            'true_positives': true_positives,
            'false_positives': false_positives,
            'unclassified': total - true_positives - false_positives,
            'severity_distribution': severity_counts,
            'average_confidence': avg_confidence
        }


# Alternative implementation without subprocess - using direct API call
class LLMCornerCaseAnalyzerAPI(BaseAgent):
    """
    LLM Corner Case Analyzer using direct API calls

    Requires anthropic package: pip install anthropic
    """

    def __init__(self, config: Optional[Dict] = None):
        super().__init__("LLMCornerCaseAnalyzerAPI", config)
        self.model = config.get('model', 'claude-sonnet-4-6') if config else 'claude-sonnet-4-6'
        self.api_key = config.get('api_key') if config else None

        # Try to import anthropic
        try:
            import anthropic
            self.client = anthropic.Anthropic(api_key=self.api_key) if self.api_key else None
        except ImportError:
            self.client = None

    def analyze(self, data: Any) -> AgentResult:
        """Analyze corner cases using direct API"""
        self.start()

        if not self.client:
            self.finish()
            return self.create_result(
                success=False,
                errors=['anthropic package not installed or no API key provided']
            )

        try:
            corner_cases = data.get('corner_cases', [])
            api_key = data.get('api_key', self.api_key)

            if not corner_cases:
                self.finish()
                return self.create_result(
                    success=True,
                    data={'analyzed_cases': [], 'summary': {}},
                    metadata={'message': 'No corner cases to analyze'}
                )

            # Analyze in batches
            analyzed_cases = []
            for case in corner_cases[:self.max_cases]:
                analyzed = self._analyze_case_api(case, api_key)
                if analyzed:
                    analyzed_cases.append(analyzed)

            summary = self._generate_summary(analyzed_cases)

            self.finish()
            return self.create_result(
                success=True,
                data={
                    'analyzed_cases': analyzed_cases,
                    'summary': summary
                },
                metadata={
                    'total_analyzed': len(analyzed_cases),
                    'execution_time': self.get_execution_time()
                }
            )

        except Exception as e:
            self.finish()
            return self.create_result(
                success=False,
                errors=[str(e)]
            )

    def _analyze_case_api(self, case: Dict, api_key: Optional[str]) -> Optional[Dict]:
        """Analyze a single case using API"""
        import anthropic

        try:
            client = anthropic.Anthropic(api_key=api_key) if api_key else self.client

            prompt = self._build_analysis_prompt(case, {})

            message = client.messages.create(
                model=self.model,
                max_tokens=1000,
                messages=[{
                    'role': 'user',
                    'content': prompt
                }]
            )

            response = message.content[0].text
            return self._parse_llm_response(response, case)

        except Exception as e:
            case['llm_error'] = str(e)
            case['llm_analyzed'] = False
            return case
