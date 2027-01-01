from langgraph.graph import END, StateGraph

from src.agent.nodes import (
    email_analyst_agent,
    remediation_agent,
    threat_hunter_agent,
    ticketing_agent,
    correlation_agent_node,
    endpoint_analyst_node,
    memory_analyst_node,
    network_analyst_node,
    parser_node,
    reporter_node,
)
from src.agent.state import AgentState


def build_forensic_graph(skip_nodes: set[str] | None = None):
    """Builds the multi-agent LangGraph state machine, optionally skipping already-checkpointed nodes."""
    skip = set(skip_nodes or set())

    def _wrap(name: str, fn):
        if name not in skip:
            return fn

        def _skip_node(state: AgentState):
            return {}

        return _skip_node

    workflow = StateGraph(AgentState)

    # 1. Ingestion
    workflow.add_node("parser", _wrap("parser", parser_node))

    # 2. Specialized Sub-Agents
    workflow.add_node("endpoint_agent", _wrap("endpoint_agent", endpoint_analyst_node))
    workflow.add_node("network_agent", _wrap("network_agent", network_analyst_node))
    workflow.add_node("memory_agent", _wrap("memory_agent", memory_analyst_node))
    workflow.add_node("email_agent", _wrap("email_agent", email_analyst_agent))
    workflow.add_node("remediation_agent", _wrap("remediation_agent", remediation_agent))
    workflow.add_node("threat_hunter_agent", _wrap("threat_hunter_agent", threat_hunter_agent))
    workflow.add_node("ticketing_agent", _wrap("ticketing_agent", ticketing_agent))

    # 3. Lead Correlation
    workflow.add_node("correlation", _wrap("correlation", correlation_agent_node))

    # 4. Final Reporting
    workflow.add_node("reporter", _wrap("reporter", reporter_node))
    
    workflow.set_entry_point("parser")
    
    # Fan-out: parser sends data to all three specialized agents
    workflow.add_edge("parser", "endpoint_agent")
    workflow.add_edge("parser", "network_agent")
    workflow.add_edge("parser", "memory_agent")
    workflow.add_edge("parser", "email_agent")
    
    # Fan-in: all three specialized agents must complete before correlation
    workflow.add_edge("endpoint_agent", "correlation")
    workflow.add_edge("network_agent", "correlation")
    workflow.add_edge("memory_agent", "correlation")
    workflow.add_edge("email_agent", "correlation")
    
    workflow.add_edge("correlation", "reporter")
    workflow.add_edge("reporter", "remediation_agent")
    workflow.add_edge("remediation_agent", "threat_hunter_agent")
    workflow.add_edge("threat_hunter_agent", "ticketing_agent")
    workflow.add_edge("ticketing_agent", END)
    
    return workflow.compile()

if __name__ == "__main__":
    app = build_forensic_graph()
    print("Multi-Agent Graph compiled successfully.")
