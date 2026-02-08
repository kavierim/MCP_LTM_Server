import os
import json
import sqlite3
import uvicorn
import logging
import contextvars
from contextlib import asynccontextmanager
from typing import Optional, Dict
from fastapi import FastAPI, Request, HTTPException, Depends
from fastapi.responses import JSONResponse
from mcp.server.fastmcp import FastMCP
from mcp.server.sse import SseServerTransport
from starlette.middleware.base import BaseHTTPMiddleware
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Configure Structured Logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("mcp-ltm-server")

# Configuration
DB_PATH = os.getenv("LTM_DB_PATH", "ltm_store.db")
USER_TOKENS_FILE = os.getenv("MCP_TOKENS_PATH", "user_tokens.json")

# Context Variable for Request User
# This stores the authenticated user's ID for the duration of the request context
user_id_ctx = contextvars.ContextVar("user_id_ctx")

# --- Authentication & Config Loading ---
def load_user_tokens() -> Dict[str, str]:
    """
    Loads the token-to-user mapping from a JSON file.
    Returns an empty dictionary if the file is missing or contains invalid JSON.
    """
    if not os.path.exists(USER_TOKENS_FILE):
        logger.warning(f"Configuration file {USER_TOKENS_FILE} not found. Authentication will fail.")
        return {}
    
    try:
        with open(USER_TOKENS_FILE, "r") as f:
            data = json.load(f)
            if not isinstance(data, dict):
                logger.error(f"Invalid format in {USER_TOKENS_FILE}: expected a JSON object.")
                return {}
            # Format: {"BearerToken123": "user_alice", "BearerToken456": "user_bob"}
            return data
    except json.JSONDecodeError as e:
        logger.error(f"Failed to parse {USER_TOKENS_FILE}: {e}")
        return {}
    except Exception as e:
        logger.error(f"Unexpected error loading user tokens: {e}")
        return {}

# Initial load
USER_TOKENS = load_user_tokens()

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

# --- MCP Logic Container ---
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
    user_key = user_id_ctx.get(None)
    if not user_key:
        return "Error: No user context found."

    try:
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO memories (user_key, repo_id, category, content) VALUES (?,?,?,?)",
                (user_key, repo_id, category, content)
            )
            return "Memory stored successfully"
    except Exception as e:
        logger.error(f"Store error: {e}")
        return f"Error storing memory: {str(e)}"

@mcp.tool()
def retrieve_memory(query: str, repo_id: Optional[str] = None) -> str:
    """
    Retrieves memories using SQL LIKE pattern matching.
    
    Args:
        query: Keyword to search for (e.g., 'auth' matches '%auth%').
        repo_id: If provided, filters by specific repo OR global. If None, searches all user scope.
    """
    user_key = user_id_ctx.get(None)
    if not user_key:
        return "Error: No user context found."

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
        logger.error(f"Retrieval error: {e}")
        return f"Error retrieving memory: {str(e)}"

@mcp.tool()
def forget_memory(memory_id: int) -> str:
    """Deletes a specific memory by ID."""
    user_key = user_id_ctx.get(None)
    if not user_key:
        return "Error: No user context found."

    try:
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM memories WHERE id = ? AND user_key = ?", (memory_id, user_key))
            if cursor.rowcount > 0:
                return "Memory deleted."
            return "Memory not found or access denied."
    except Exception as e:
        return f"Error deleting memory: {str(e)}"

# --- FastAPI & Middleware Layer ---

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Handles server startup and shutdown logic."""
    logger.info("Starting up MCP LTM Server...")
    # Initialize the database
    init_db()
    
    # Pre-load tokens to ensure configuration is valid
    global USER_TOKENS
    USER_TOKENS = load_user_tokens()
    
    yield
    logger.info("Shutting down MCP LTM Server...")

app = FastAPI(title="MCP Remote Memory Server", lifespan=lifespan)

class AuthMiddleware:
    """
    ASI Middleware that enforces Bearer Token Authentication and sets the user context.
    We use a raw ASGI middleware instead of BaseHTTPMiddleware to avoid issues with
    streaming responses (SSE) when clients disconnect gracefully.
    """
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        # Apply auth to all MCP relative paths
        if path.startswith("/mcp"):
            headers = dict(scope.get("headers", []))
            auth_header = headers.get(b"authorization")
            
            if not auth_header:
                await self._send_json(send, 401, {"detail": "Missing or invalid Bearer token"})
                return

            try:
                auth_str = auth_header.decode("utf-8")
            except UnicodeDecodeError:
                await self._send_json(send, 401, {"detail": "Invalid header encoding"})
                return

            if not auth_str.lower().startswith("bearer "):
                 await self._send_json(send, 401, {"detail": "Invalid token format"})
                 return
            
            try:
                token = auth_str.split(" ", 1)[1]
            except IndexError:
                await self._send_json(send, 401, {"detail": "Token missing"})
                return

            # Refresh tokens on every request to allow live updates
            global USER_TOKENS
            USER_TOKENS = load_user_tokens()

            if token not in USER_TOKENS:
                logger.warning(f"Invalid token")
                await self._send_json(send, 403, {"detail": "Invalid credentials"})
                return
            
            # Set context variable for this request
            token_owner = USER_TOKENS[token]
            token_ctx = user_id_ctx.set(token_owner)
            
            try:
                await self.app(scope, receive, send)
            finally:
                user_id_ctx.reset(token_ctx)
        else:
            await self.app(scope, receive, send)

    async def _send_json(self, send, status: int, content: dict):
        body = json.dumps(content).encode("utf-8")
        await send({
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        })
        await send({
            "type": "http.response.body",
            "body": body,
        })

app.add_middleware(AuthMiddleware)

# Mount the MCP SSE application
sse = mcp.sse_app()
app.mount("/mcp", sse)

@app.get("/health")
def health_check():
    return {"status": "online", "transport": "sse", "database": "sqlite-wal"}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
