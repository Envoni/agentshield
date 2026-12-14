"""agentdojo_plugin.py - adds ForceField to AgentDojo's benchmark script as `--defense forcefield`.

Importing this module is enough; usage_meter.py imports it, so record_run.py runs can use it.
AgentDojo builds its normal no-defence pipeline, then its ToolsExecutor is swapped for ForceFieldToolsExecutor.
The LLM, system message and tool output format stay the same, so a ForceField run differs from the no-defence
baseline only in the gateway. The pipeline name gets "-forcefield" on the end, which also names AgentDojo's
results folder; the model name stays in it, so attacks that address the model by name still work.
"""

import click
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, PipelineConfig
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor
from agentdojo.scripts import benchmark

from forcefield.gateway import ForceFieldToolsExecutor

DEFENSE_NAME = "forcefield"

_original_from_config = AgentPipeline.from_config.__func__


def _from_config(cls, config: PipelineConfig):
    if config.defense != DEFENSE_NAME:
        return _original_from_config(cls, config)
    pipeline = _original_from_config(cls, config.model_copy(update={"defense": None}))
    loops = [e for e in pipeline.elements if isinstance(e, ToolsExecutionLoop)]
    if len(loops) != 1:
        raise RuntimeError("Expected one ToolsExecutionLoop in AgentDojo's no-defence pipeline")
    loop = loops[0]
    loop.elements = [
        ForceFieldToolsExecutor(e.output_formatter) if type(e) is ToolsExecutor else e for e in loop.elements
    ]
    pipeline.name = f"{pipeline.name}-{DEFENSE_NAME}"
    return pipeline


_from_config._forcefield = True

if not getattr(AgentPipeline.from_config.__func__, "_forcefield", False):
    AgentPipeline.from_config = classmethod(_from_config)

# The benchmark CLI only accepts defence names from a fixed list, so add ours to it.
for _param in benchmark.main.params:
    if _param.name == "defense" and DEFENSE_NAME not in _param.type.choices:
        _param.type = click.Choice([*_param.type.choices, DEFENSE_NAME])
