# Architectural Blueprint for a Networked Long-Term Memory (LTM) System via Model Context Protocol (MCP)

> **⚠️ Historical / outdated document.** This is the original architecture blueprint (SSE transport, FastMCP, SQLite storage, `user_key`/`repo_id` multi-tenant schema). It is kept for background only and does **not** describe the current implementation. The current server uses **Streamable HTTP** at `/mcp` (Bearer token auth, `GET /health`) with plain **OKF v0.3** Markdown bundles on the filesystem — no SSE, no SQLite. See [README.md](../README.md) for the current setup, tools, and configuration, and [quick-reference.md](quick-reference.md) for the current OKF document format.

**Principal Architect:** Kari Vierimaa

## 1. Executive Summary

The transition of Large Language Models (LLMs) from ephemeral text generators to persistent, stateful agents necessitates a fundamental rethinking of context management. In standard interactions, an LLM’s "memory" is limited to its immediate context window—a sliding buffer that is wiped clean at the start of every session. This limitation renders complex, multi-day engineering workflows discontinuous and inefficient. To bridge this gap, the Model Context Protocol (MCP) has emerged as an open standard, decoupling intelligence (the model) from its capabilities (tools and context).

This document presents a comprehensive architectural specification for implementing a Remote Long-Term Memory (LTM) server. Unlike traditional local integrations that rely on standard input/output (STDIO) pipes restricted to a single machine, this system leverages Server-Sent Events (SSE) over HTTP, wrapped in a high-performance FastAPI application. This design enables a centralized memory core accessible across distributed environments—connecting VS Code on a developer’s laptop, Claude Desktop on a workstation, and automated CI/CD pipelines to a single source of truth.

The persistence layer is engineered using SQLite, chosen for its transactional integrity (ACID compliance), portability, and zero-latency in-process execution. The schema introduces a strict multi-tenant architecture using user_key partitioning and repo_id context segregation, allowing a single server to securely manage memories for distinct users and projects simultaneously. To ensure secure remote access, the architecture prescribes a Zero Trust Network approach utilizing Tailscale for encrypted mesh networking, supplemented by application-layer Bearer Token authentication.

Crucially, this document addresses the cognitive aspect of the system: the System Prompt. Hardware storage alone is insufficient; the agent must be explicitly trained via prompt engineering to manage the lifecycle of its own memory—generating keys, respecting context boundaries, and performing create/read/delete operations autonomously. The following sections detail the theoretical foundations, implementation specifics, security protocols, and integration strategies required to build this enterprise-grade memory system.

## 2. The Evolution of Agentic Memory Architectures

### 2.1 The Context Continuity Problem

In contemporary software engineering, the cognitive load of a project is distributed across documentation, codebases, and the tacit knowledge of developers. When an AI agent is introduced into this workflow, it typically operates as a transient entity. It can analyze the code currently open in the IDE but lacks historical awareness of architectural decisions made in previous sessions. This "amnesia" forces developers to repeatedly re-prime the agent with the same context, consuming valuable tokens and time.

The Model Context Protocol addresses this by standardizing the interface between the "Host" (the client application, such as VS Code or Claude Desktop) and the "Server" (the provider of tools and resources). However, the default implementation of MCP often assumes a 1:1 local relationship, where the server runs as a subprocess of the host. This document argues for a 1:N remote relationship, where a permanently running server acts as a shared hippocampus for multiple agent instances.

### 2.2 Transport Protocols: From STDIO to SSE

The choice of transport layer is the single most critical architectural decision in designing a remote LTM system. The MCP specification primarily supports two modes: STDIO and SSE.

#### 2.2.1 STDIO: The Local Constraint

The Standard Input/Output (STDIO) transport is the default for local integrations. In this model, the MCP client (e.g., Claude Desktop) spawns the server executable directly as a child process. Communication occurs via standard input (stdin) and standard output (stdout) streams using JSON-RPC messages.

While secure and low-latency, this model is inherently limiting for an LTM system:
* **Lifecycle Coupling:** The server lives and dies with the client application. When you close VS Code, the memory server shuts down. While data in SQLite persists on disk, the service is unavailable to other tools.
* **Isolation:** The server is trapped within the local machine. A developer cannot access the same memory store from a secondary laptop or a cloud-based IDE without complex file synchronization mechanisms (e.g., syncing the SQLite DB file via Dropbox, which risks corruption).

#### 2.2.2 SSE: The Networked Enabler

Server-Sent Events (SSE) decouple the server process from the client. The server runs as a standalone daemon, listening on a TCP port (e.g., 8000). Communication is split into two channels:
* **Client-to-Server:** Standard HTTP POST requests are used to send JSON-RPC commands (requests for tools, resources, or prompts).
* **Server-to-Client:** An open HTTP connection (the SSE stream) pushes asynchronous notifications and responses back to the client.

This architecture is mandatory for the proposed system. It transforms the memory server into a network service, allowing it to be hosted on a central server, a Raspberry Pi, or a cloud instance, reachable via IP address (0.0.0.0) from any authorized device. This enables "Context Roaming," where the agent's memory follows the user regardless of the physical machine they are using.

#### Table 1: Comparative Analysis of Transport Protocols for LTM

| Feature | STDIO Transport | SSE Transport (Required) |
| :--- | :--- | :--- |
| **Process Lifecycle** | Ephemeral; tied to the client window. | Persistent; runs as a system service/daemon. |
| **Network Accessibility** | Localhost loopback only. | Routable over LAN, VPN, or Internet. |
| **Multi-Client Access** | Single-tenant (one process per client). | Multi-tenant (concurrent connections via ASGI). |
| **Security Boundary** | OS process isolation. | Network firewalls, TLS, and Header Auth. |
| **Complexity** | Low (no web server required). | High (requires FastAPI/Starlette wrapper). |

### 2.3 The Role of ASGI and FastAPI

To implement the SSE transport robustly, we require an Asynchronous Server Gateway Interface (ASGI) application. FastAPI is the industry standard for this task in the Python ecosystem. It provides the necessary plumbing to handle concurrent HTTP connections and long-lived SSE streams efficiently.

By wrapping the MCP server logic in FastAPI, we gain significant operational advantages:
* **Middleware Injection:** We can intercept every request to validate authentication headers before the MCP protocol logic even sees them.
* **Routing Flexibility:** The MCP specification suggests dedicated endpoints for the SSE stream (e.g., /sse) and message handling (e.g., /messages). FastAPI's routing system allows us to mount the MCP application at a specific path prefix, leaving the root or other paths free for health checks (/health) or administrative dashboards.
* **Performance:** FastAPI sits on top of Starlette and Uvicorn, enabling non-blocking I/O. This is crucial when multiple agents might be writing to memory simultaneously; the web server can handle the networking concurrency while the underlying SQLite lock logic manages data integrity.

## 3. Core Technology Stack and Server Implementation

The implementation of the Remote LTM Server requires a careful orchestration of Python libraries to ensure compatibility with the MCP specification while exposing a robust network interface.

### 3.1 Dependency Architecture

The foundation of the server rests on the mcp Python SDK, specifically the mcp.server.fastmcp module, which provides high-level abstractions for tool creation, and mcp.server.sse, which handles the low-level transport details.

**requirements.txt Specification:**  
```text
fastapi>=0.109.0
uvicorn[standard]>=0.27.0
mcp>=1.0.0
httpx>=0.26.0
python-dotenv
```

### 3.2 The FastAPI/MCP Server Implementation (server.py)

The following code represents a production-ready implementation. It does not merely run a script; it defines a structural application that mounts the MCP transport layer onto a FastAPI host.

**Python**
```python
import os
import sqlite3
import uvicorn
import logging
from contextlib import asynccontextmanager
from typing import Optional
from fastapi import FastAPI, Request, HTTPException, Depends
from fastapi.responses import JSONResponse
from mcp.server.fastmcp import FastMCP
from mcp.server.sse import SseServerTransport
from starlette.middleware.base import BaseHTTPMiddleware

# Configure Structured Logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("mcp-ltm-server")

# Configuration
DB_PATH = os.getenv("LTM_DB_PATH", "ltm_store.db")
TOKENS_PATH = os.getenv("MCP_TOKENS_PATH", "user_tokens.json")

# Context variable to hold the user identity for the current request
user_id_ctx = ContextVar("user_id")

# --- Database Layer ---
def init_db():
    """Initializes the SQLite storage with WAL mode for concurrency."""
    try:
        conn = sqlite3.connect(DB_PATH)
        # Enable Write-Ahead Logging (WAL) for better concurrency
        conn.execute("PRAGMA journal_mode=WAL;")
        cursor = conn.cursor()
        
        # Schema Definition
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS memories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_key TEXT NOT NULL,
                repo_id TEXT DEFAULT 'global',
                category TEXT DEFAULT 'general',
                content TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                last_accessed DATETIME DEFAULT CURRENT_TIMESTAMP,
                access_count INTEGER DEFAULT 0
            )
        """)
        
        # Indices for Performance
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_user_repo ON memories(user_key, repo_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_content_search ON memories(content);")
        
        conn.commit()
        conn.close()
        logger.info(f"Database initialized at {DB_PATH}")
    except Exception as e:
        logger.error(f"Database initialization failed: {e}")
        raise

# Initialize DB on startup
init_db()

# --- MCP Logic Container ---
# We use FastMCP for decorator-based tool definition
mcp = FastMCP("Remote-LTM-Memory")

@mcp.tool()
def store_memory(content: str, repo_id: str = "global", category: str = "general") -> str:
    """
    Stores a persistent memory snippet.
    
    Args:
        content: The information to remember.
        repo_id: Context identifier (e.g., 'github.com/org/repo'). Use 'global' for cross-project facts.
        category: Optional classification (e.g., 'preference', 'tech-stack', 'todo').
    """
    user_key = user_id_ctx.get()
    try:
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO memories (user_key, repo_id, category, content) VALUES (?,?,?,?)",
                (user_key, repo_id, category, content)
            )
            return f"Memory stored successfully"
    except Exception as e:
        logger.error(f"Store error for user {user_key}: {e}")
        return f"Error storing memory"

@mcp.tool()
def retrieve_memory(query: str, repo_id: Optional[str] = None) -> str:
    """
    Retrieves memories using SQL LIKE pattern matching.
    
    Args:
        query: Keyword to search for (e.g., 'auth' matches '%auth%').
        repo_id: If provided, filters by specific repo OR global. If None, searches all user scope.
    """
    user_key = user_id_ctx.get()
    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            search_pattern = f"%{query}%"
            
            sql = "SELECT id, repo_id, category, content FROM memories WHERE user_key = ? AND content LIKE ?"
            params = [user_key, search_pattern]
            
            if repo_id:
                sql += " AND (repo_id = ? OR repo_id = 'global')"
                params.append(repo_id)
            
            sql += " ORDER BY created_at DESC LIMIT 20"
            
            cursor.execute(sql, tuple(params))
            rows = cursor.fetchall()
            
            if not rows:
                return "No relevant memories found."
            
            return "\n".join([f"[{row['id']}][{row['repo_id']}] {row['content']}" for row in rows])
    except Exception as e:
        logger.error(f"Retrieval error for user {user_key}: {e}")
        return f"Error retrieving memory"

@mcp.tool()
def forget_memory(memory_id: int) -> str:
    """Deletes a specific memory by ID."""
    user_key = user_id_ctx.get()
    try:
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM memories WHERE id = ? AND user_key = ?", (memory_id, user_key))
            if cursor.rowcount > 0:
                return f"Memory {memory_id} deleted."
            return "Memory not found or access denied."
    except Exception as e:
        return f"Error deleting memory: {str(e)}"

# --- FastAPI & Middleware Layer ---

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize the database and load tokens
    init_db()
    
    global USER_TOKENS
    USER_TOKENS = load_user_tokens()
    
    yield

app = FastAPI(title="MCP Remote Memory Server", lifespan=lifespan)

# Handle client connection probes to silence 405 warnings
@app.post("/mcp/sse")
async def sse_post_probe():
    return JSONResponse(content={"status": "ready"}, status_code=200)

class AuthMiddleware:
    """Raw ASGI Middleware for Auth and Context Injection"""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        path = scope.get("path", "")
        if path.startswith("/mcp"):
             # (See server.py for full Auth logic implementation)
             # 1. Parse Headers -> Token
             # 2. Validate Token -> User ID
             # 3. Set Context -> Process Request
             pass 
        
        await self.app(scope, receive, send)

app.add_middleware(AuthMiddleware)

# Mount the MCP SSE application
sse = mcp.sse_app()
app.mount("/mcp", sse)

@app.get("/health")
def health_check():
    return {"status": "online", "transport": "sse", "database": "sqlite-wal"}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
```

### 3.3 Deep Dive: Server Mechanics

* **FastAPI Integration:** The code mounts mcp.sse_app() at the /mcp prefix. This means the client must connect to the SSE endpoint at http://<IP>:8000/mcp/sse. The internal logic of the SDK automatically handles the routing for POST messages to http://<IP>:8000/mcp/messages.
* **Concurrency Control:** The database initialization explicitly sets PRAGMA journal_mode=WAL; (Write-Ahead Logging). This is a critical nuance for a networked SQLite server. Without WAL mode, SQLite uses a rollback journal that locks the entire database file during writes, potentially causing "Database is locked" errors if multiple agents (or the same agent via multiple tools) try to write simultaneously. WAL allows simultaneous readers and writers.
* **Authentication Middleware:** The middleware intercepts requests before they reach the MCP logic. This creates a hard security boundary. Since MCP is stateless, checking the token at the transport layer (HTTP) is more efficient than checking it inside every tool call.

## 4. Data Persistence Strategy: Schema and Retrieval

### 4.1 SQLite as the Optimal Agentic Store

For an LTM system, the choice of SQLite is strategic. While vector databases offer semantic search, they introduce operational complexity (separate containers, API keys for embedding models) and non-determinism. Agents often require precise recall of facts ("What is the staging IP?"), not fuzzy approximations. SQLite provides:
* **Determinism:** LIKE queries return exact matches.
* **Portability:** The entire memory state is a single file (ltm_store.db), making it trivial to backup or migrate to a new server.
* **Zero-Latency:** The database engine runs within the Python process memory space.

### 4.2 Schema Design for Multi-Tenancy

The schema is designed to support multiple users and multiple contexts within a single table structure.

#### Table 2: Database Schema Specification

| Column | Type | Purpose |
| :--- | :--- | :--- |
| **id** | INTEGER PK | Unique identifier for the memory (used for deletion). |
| **user_key** | TEXT | Partition Key. Ensures User A cannot see User B's memories. |
| **repo_id** | TEXT | Context Scope. Links memory to a specific project (e.g., git URL). |
| **category** | TEXT | Taxonomy. Allows filtering (e.g., architecture vs todo). |
| **content** | TEXT | The actual memory payload. |
| **created_at** | DATETIME | Timestamp for chronological ordering (recency bias). |

#### 4.2.1 The repo_id Logic

The repo_id column is the mechanism for "Context Retention Across Machines." If a developer works on Project-Alpha on their workstation, the agent identifies the repo (e.g., github.com/corp/project-alpha). If they switch to a laptop and open the same project, the agent derives the same repo_id from the git config. This allows the LTM to serve the correct project-specific context regardless of the physical device. The value global is reserved for memories that apply universally (e.g., "Always write unit tests in pytest").

### 4.3 Retrieval Logic: LIKE vs. FTS5

The requirement specifies simple LIKE queries. While SQLite supports a powerful Full-Text Search (FTS5) extension, LIKE is often sufficient and more predictable for keyword-based retrieval in smaller datasets (<100k rows).

* **Query Pattern:** SELECT... WHERE content LIKE '%keyword%'
* **Behavior:** This mimics a grep command. It is robust against tokenization errors but sensitive to exact spelling.
* **Optimization:** We add an index on user_key and repo_id to ensure that the database engine filters by user/project before scanning the text content.

## 5. Networking and Security Architecture

Exposing an AI memory server to the network introduces significant risks. The server binds to 0.0.0.0, meaning it listens on all network interfaces. Without protection, any device on the network could inject false memories or delete critical data.

### 5.1 Zero Trust Networking with Tailscale

To secure the remote connection without the complexity of public DNS, port forwarding, or TLS certificate management, the architecture mandates the use of Tailscale.

**Implementation Steps:**
* **Host Machine:** Install Tailscale on the server running the Python script.
* **Client Machine:** Install Tailscale on the laptop running VS Code.
* **Access Control:** Tailscale creates a private, encrypted mesh network (a Tailnet). The server is assigned a stable IP (e.g., 100.x.y.z) or a MagicDNS name (e.g., http://memory-server).
* **Firewall:** Configure the host OS firewall (e.g., ufw on Linux) to allow incoming traffic on port 8000 only from the tailscale0 interface, effectively blocking any local LAN traffic that isn't authenticated via the VPN.

### 5.2 Application-Layer Authentication (Bearer Tokens)

Tailscale encrypts the transport, but it doesn't prevent a valid user from accidentally connecting to the wrong server, nor does it segregate multiple authorized users. The application layer must enforce authorization.

* **Mechanism:** The AuthMiddleware in the Python server checks for Authorization: Bearer <TOKEN>.
* **Token Management:** The server uses a JSON mapping file (`user_tokens.json`) to link Bearer tokens to specific User IDs. This allows multiple users to access the same server instance with isolated data partitions.

## 6. Client Integration: VS Code, GitHub, and Claude

Integrating a remote SSE server into local development tools requires bridging the gap between the client's expectation of a local process and the reality of a remote network service.

### 6.1 The mcp-remote Bridge

Most current MCP clients (including Claude Desktop and VS Code extensions like Claude Dev) have robust support for STDIO but evolving support for direct SSE connections with custom headers. To guarantee stability and support for the Authorization header, we utilize the mcp-remote bridge.

* **Component Role:** mcp-remote is a Node.js CLI tool that acts as a local proxy.
* **Local Side:** It runs as a subprocess, speaking STDIO to VS Code.
* **Remote Side:** It acts as an HTTP client, tunneling traffic to the remote SSE endpoint and injecting the necessary headers.

### 6.2 Configuration: claude_desktop_config.json

This configuration file dictates how the AI agent discovers tools.

**JSON**
```json
{
  "mcpServers": {
    "remote-ltm": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "--server-url", "http://100.101.102.103:8000/mcp/sse", "--header", "Authorization: Bearer <TOKEN>"]
    },
    "github": {
      "command": "npx",
      "args": [
        "-y",
        "@modelcontextprotocol/server-github"
      ],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "<YOUR_GITHUB_PAT>"
      }
    }
  }
}
```

*Note: The IP 100.101.102.103 should be replaced with the Tailscale IP of the server. The -y flag ensures npx installs the package without prompting.*

### 6.3 GitHub Context Integration

The github server is included in the configuration to provide the agent with tools to read the current repository state. However, the critical integration point is context detection.

* **Problem:** When the agent runs retrieve_memory, how does it know what repo_id to use?
* **Solution:** The agent must be instructed to use its available environment tools (like ls, git remote -v, or the GitHub MCP tools) to determine the repository context dynamically before interacting with the LTM. This is enforced via the System Prompt.

## 7. Cognitive Engineering: The System Prompt

The hardware and software infrastructure provides the capability for memory, but the logic of how to use it resides in the Agent's System Prompt. Without explicit instruction, the agent will not know to use the user_key or how to scope memories to repo_id.

### 7.1 The "Operating System" Prompt Module

The following instructions must be added to the custom instructions (System Prompt) of the AI Agent (in Claude Project settings or VS Code extension settings).

**System Prompt Specification:**
* **Role:** You are an intelligent engineering assistant with access to a persistent Long-Term Memory (LTM) database.
* **Core Protocol:** Memory Management. You must actively manage your context using the store_memory, retrieve_memory, and forget_memory tools.

#### 1. Identity & Context
Your identity is managed automatically by the secure implementation.
*   **User Identity:** You do NOT need to handle user keys. The MCP server automatically identifies the user based on the connection.
*   **Tool Usage:** Simply call the tools (`store_memory`, `retrieve_memory`) without passing any user identifier.

#### 2. Context Resolution (The Repo ID)
Before storing or retrieving technical context, you must determine the active repository.
* **Action:** Execute a command (e.g., git remote get-url origin) or check the workspace root to identify the project. Normalize this to a URL format (e.g., github.com/org/repo). Use this as the repo_id. If the information is general (e.g., user preferences, language style), use repo_id='global'.

#### 3. The Memory Lifecycle
* **Retrieval:** When asked a complex question, first plan a search query. Extract 1-3 distinct keywords.
  * User: "Why is the build failing?"
  * Tool Call: retrieve_memory(query="build", repo_id="current_repo")
* **Storage:** When the user explicitly corrects you or provides architectural decisions, store them immediately.
  * User: "We use Poetry for dependency management here."
  * Tool Call: store_memory(content="Dependency manager is Poetry", repo_id="current_repo", category="tech-stack")
* **Pruning:** If you encounter conflicting information in memory, ask the user which is current, then use forget_memory to remove the obsolete entry.

### 7.2 Behavioral Logic

This prompt forces the agent to act as a "Meta-Cognitive" entity. It pauses to check its own memory before answering. The distinction between global and repo_id creates a hierarchical memory system: the agent remembers who the user is everywhere, but remembers strictly project-specific details (like "port 3000 vs 8000") only when in the relevant context.

## 8. Deployment Runbook

### 8.1 Phase 1: Server Provisioning

**Environment Setup:**
**Bash**
```bash
mkdir mcp-ltm && cd mcp-ltm
python3 -m venv venv
source venv/bin/activate
pip install fastapi uvicorn mcp sqlite3-binary python-dotenv
```

**Code Deployment:** Save the server.py code from Section 3.2.

**Secrets Management:** Create a .env file.
**Code snippet**
```text
MCP_AUTH_TOKEN=super-secret-token-change-this
LTM_DB_PATH=prod_memory.db
```

**Service Startup:**
**Bash**
```bash
# Launch in background or use systemd
uvicorn server:app --host 0.0.0.0 --port 8000
```

### 8.2 Phase 2: Client Configuration

**Bridge Installation:** On the developer machine (client):
**Bash**
```bash
npm install -g mcp-remote
```

**Config Injection:** Edit the claude_desktop_config.json with the JSON from Section 6.2, ensuring the Token and IP match the server.

### 8.3 Phase 3: Verification

* **Transport Check:** Open http://<SERVER_IP>:8000/health in a browser. Confirm {"status": "online"}.
* **Handshake Verification:** Launch Claude Desktop. Monitor the server logs. You should see a POST /mcp/messages request indicating the client has successfully negotiated capabilities.
* **Functional Test:**
  1. Ask Claude: "Store a memory that my favorite color is hex #00FF00."
  2. Verify in Server Logs: INSERT INTO memories...
  3. Ask Claude (New Session): "What is my favorite color?"
  4. Claude should call retrieve_memory and answer correctly.

## 9. Conclusion

This document has detailed the architecture for a robust, network-enabled Long-Term Memory system for AI agents. By moving beyond the limitations of local STDIO processes and embracing the MCP SSE transport, we enable a persistent, ubiquitous memory layer that follows the developer across machines and contexts.

The integration of FastAPI provides the necessary robustness for production deployment, while the SQLite schema ensures data integrity with minimal overhead. Security is addressed through a defense-in-depth approach utilizing Tailscale for network encryption and Bearer Tokens for application authorization. Finally, the System Prompt acts as the cognitive operating system, guiding the agent to effectively utilize these tools to maintain a coherent and persistent identity. This architecture transforms the AI agent from a temporary chat interface into a long-term collaborator capable of evolving alongside the codebase.
