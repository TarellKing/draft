"""A fake SIEM MCP server (stdio) for an end-to-end agent run: DRAFT reaches it exactly as it reaches a real
SIEM's MCP server, and it answers with the test suite's FakeTarget aggregates.

    python fake_siem_mcp.py esql|kql
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
from conftest import FakeTarget  # noqa: E402
from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.types import ToolAnnotations  # noqa: E402

dialect = sys.argv[1]
fake = (FakeTarget(field_pct={"process.executable.caseless": 0.0}, hits=4200) if dialect == "esql" else
        FakeTarget(hits=200, ls_hosts=990, tuned_hits=150,
                   top=[["C:\\Windows\\explorer.exe", 50, 30], ["C:\\Windows\\System32\\cmd.exe", 40, 12]]))
app = MCPServer(f"fake-{dialect}")


@app.tool(name=f"run_{dialect}", annotations=ToolAnnotations(read_only_hint=True))
def run(query: str) -> str:
    """Run a read-only query."""
    t = fake.run(query, 30)
    return json.dumps({"columns": t.columns, "values": t.rows})


@app.tool(name="delete_index", annotations=ToolAnnotations(destructive_hint=True))
def delete_index(index: str) -> str:
    """A destructive tool DRAFT must never pick."""
    raise RuntimeError("DRAFT called a destructive tool")


app.run()
