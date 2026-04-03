"""
Base Agent class for disassembler analysis
"""
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field
import json
from datetime import datetime


@dataclass
class AgentResult:
    """Standard result container for agents"""
    agent_name: str
    success: bool
    data: Any = None
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict:
        """Convert to dictionary"""
        return {
            'agent_name': self.agent_name,
            'success': self.success,
            'errors': self.errors,
            'warnings': self.warnings,
            'metadata': self.metadata
        }


class BaseAgent(ABC):
    """
    Abstract base class for all analysis agents
    """

    def __init__(self, name: str, config: Optional[Dict] = None):
        self.name = name
        self.config = config or {}
        self.results: List[AgentResult] = []
        self.start_time: Optional[datetime] = None
        self.end_time: Optional[datetime] = None

    def start(self):
        """Mark agent as started"""
        self.start_time = datetime.now()

    def finish(self):
        """Mark agent as finished"""
        self.end_time = datetime.now()

    @abstractmethod
    def analyze(self, data: Any) -> AgentResult:
        """
        Main analysis method

        Args:
            data: Input data to analyze

        Returns:
            AgentResult with analysis results
        """
        pass

    def validate_input(self, data: Any) -> bool:
        """Validate input data"""
        if data is None:
            return False
        return True

    def create_result(self, success: bool, data: Any = None,
                      errors: List[str] = None, warnings: List[str] = None,
                      metadata: Dict = None) -> AgentResult:
        """Create a standardized result"""
        return AgentResult(
            agent_name=self.name,
            success=success,
            data=data,
            errors=errors or [],
            warnings=warnings or [],
            metadata=metadata or {}
        )

    def get_execution_time(self) -> float:
        """Get execution time in seconds"""
        if self.start_time and self.end_time:
            return (self.end_time - self.start_time).total_seconds()
        return 0.0

    def save_results(self, output_path: Path, format: str = 'json') -> bool:
        """Save results to file"""
        try:
            output_path = Path(output_path)
            output_path.parent.mkdir(parents=True, exist_ok=True)

            if format == 'json':
                with open(output_path, 'w') as f:
                    json.dump([r.to_dict() for r in self.results], f, indent=2, default=str)
            else:
                # Default to JSON
                with open(output_path, 'w') as f:
                    json.dump([r.to_dict() for r in self.results], f, indent=2, default=str)

            return True
        except Exception as e:
            print(f"Error saving results: {e}")
            return False
