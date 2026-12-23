"""Client-side MCP stdio bridge; never runs commands, accesses repos or writes files.
Uses one operator-configured remote endpoint, no redirects and no proxy inheritance.
The bearer is supplied to the bridge process only, not in command line arguments.
"""
import asyncio,logging,os,re,sys
from urllib.parse import urlsplit
import httpx
from mcp import ClientSession,types
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

def target(url,allow_loopback):
    p=urlsplit(url)
    if not (p.scheme=="https" or allow_loopback and p.scheme=="http" and p.hostname in {"localhost","127.0.0.1","::1"}) or not p.hostname or p.username is not None or p.password is not None or p.query or p.fragment or not re.fullmatch(r"/repos/[a-z0-9][a-z0-9-]{0,62}/mcp",p.path):
        raise ValueError("invalid configured endpoint")
    return url

async def run(url,token):
    if not re.fullmatch(r"rva_mcp_[a-zA-Z0-9_-]{43}",token):raise ValueError("missing MCP credential")
    async with httpx.AsyncClient(headers={"Authorization":"Bearer "+token},timeout=30,follow_redirects=False,trust_env=False) as http:
        async with streamable_http_client(url,http_client=http) as (read,write,_):
            async with ClientSession(read,write) as remote:
                await remote.initialize()
                svc=Server("RattleVCS stdio")
                @svc.list_tools()
                async def list_tools():
                    page=await remote.list_tools()
                    if page.nextCursor is not None or len(page.tools)>128:raise ValueError("unexpected remote tool catalog")
                    return page.tools
                @svc.call_tool()
                async def call(name,arguments):
                    try:return await remote.call_tool(name,arguments)
                    except Exception:return types.CallToolResult(isError=True,content=[types.TextContent(type="text",text="Remote tool unavailable or permission withdrawn.")])
                async with stdio_server() as (src,dst):
                    await svc.run(src,dst,svc.create_initialization_options())

if __name__=="__main__":
    logging.disable(logging.INFO)
    try:asyncio.run(run(target(os.environ.get("RATTLE_MCP_URL",""),os.environ.get("RATTLE_TEST_LOOPBACK")=="1"),os.environ.pop("RATTLE_MCP_TOKEN","")))
    except (Exception,KeyboardInterrupt):
        print("RattleVCS: connection closed or configuration invalid.",file=sys.stderr)
        raise SystemExit(1)
