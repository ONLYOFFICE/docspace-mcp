# Glossary

Terms used across the ONLYOFFICE Apps MCP Server documentation, grouped by category.

## MCP concepts

### Model Context Protocol (MCP)
An open, standardized protocol that lets large language models (LLMs) communicate
with external systems in a structured way. MCP defines how an AI agent discovers
what actions are available, calls them, and receives results — without custom
integration code for every tool. Think of it as a common language between AI and
the outside world.

→ See the [official MCP introduction](https://modelcontextprotocol.io/introduction)

### MCP server
A process that exposes capabilities (tools, resources, prompts) to an MCP client
over a defined transport. For example, the ONLYOFFICE Apps MCP Server specifically exposes ONLYOFFICE Apps operations like creating rooms, uploading, or deleting files so that AI agents can perform these operations through natural language.

### MCP client
Applications like Claude Desktop, Cursor, and Devin Desktop that connect to an MCP server and use its tools on behalf of an LLM. The client is responsible for passing tool calls from the LLM to the server and returning the
results.

### MCP host
The application or environment that runs the MCP client. For example, Claude
Desktop is both the host and the client. In more complex setups, the host might
be a custom application that embeds an MCP client library.

### Transport
The communication mechanism used between an MCP client and server. The ONLYOFFICE Apps
MCP Server supports three transports: `stdio`, `sse`, and `streamable-http`. 

| Transport | Description |
|---|---|
| `stdio` | Standard input/output. Used for local servers launched as a subprocess by the client. |
| `sse` | Server-Sent Events. A legacy HTTP-based transport, deprecated since MCP 2025-03-26 but still supported. |
| `streamable-http` | The modern HTTP-based transport. Preferred for remote servers. |

### Tool
A callable function used in MCP terminology and exposed by an MCP server. When a user prompts the LLM to perform an action, like create a room or fetch a file, it
invokes a tool by name with a set of parameters. The ONLYOFFICE Apps MCP Server exposes
[tools organized into toolsets](tools.md#regular-tools) such as `files`, `rooms`, `folders`, `people` and `ai_rooms`.

### Toolset
A named group of related tools. Toolsets let you enable or disable a whole
category of functionality at once. For example, enabling the `files` toolset
gives access to all file-related tools without listing each one individually.

### Meta tools
An ONLYOFFICE Apps MCP Server-specific feature. When enabled, meta tools allow an MCP
client to dynamically discover and select toolsets at session time, rather than
having them fixed at server startup. Useful when different clients or users need
different subsets of tools.

## ONLYOFFICE Apps concepts

### Workspace
A single ONLYOFFICE Apps instance. Your workspace has a unique URL (e.g.
`https://your-instance.onlyoffice.com`) and contains all your rooms, files, and
users. The `DOCSPACE_BASE_URL` environment variable points to your workspace.

### Room
A room is a shared space where users work together on files. Rooms have types (e.g. collaboration room, public room), configurable access levels, and their own membership lists. Rooms are distinct from folders as they sit at the top level of the ONLYOFFICE Apps hierarchy.

### Form space
A room of type `1` (formerly Form Filling room) where people fill out PDF forms and their results are collected in the Complete and In process folders. Since ONLYOFFICE Apps 4.0 form spaces are shown in the Forms app rather than in the Rooms section. The MCP server handles them with the tools of the `rooms` toolset, and `get_rooms_folder` lists them with `searchArea` set to `Forms`.

### AI rooms
Rooms that give a team an AI assistant, listed in the **AI Chat** section
rather than in the **Rooms** section. They require ONLYOFFICE Apps 4.1 or later
with AI enabled on the portal, and come in three types. The API and earlier
versions of the interface call them by the names in parentheses:

| Type | Description |
|---|---|
| Skill set (Instructions room) | Holds skills, Markdown files that tell the assistant how to do a task. |
| Knowledge base (Knowledge room) | Holds documents that are vectorized, so the assistant can find answers in them. |
| Agent (AI project) | Brings skill sets and knowledge bases together, sets the chat model, and is shared with the team. |

→ See [How to set up an AI agent](../tutorials/setup-ai-agent.md)

### Skill
A Markdown file in a skill set that tells the AI assistant how to do a
task. It starts with a YAML frontmatter between two `---` lines with a `name`
and a `description`; the assistant reads the description to decide when the
skill applies.

### Vectorization
The processing of the files in a knowledge base into a form that the AI
assistant can search by meaning. Each file reports its progress in the
`vectorizationStatus` field: `0` while in progress, `1` when completed and
`2` when failed.

### API key
A credential generated in ONLYOFFICE Apps Developer Tools. API keys are used to
authenticate programmatic access to the ONLYOFFICE Apps API. In the context of the MCP
Server, the API key is passed via `DOCSPACE_API_KEY` and all requests run under
the permissions of the key owner.

## Authentication & protocol terms

### Basic authentication
A simple HTTP authentication scheme where a username and password are sent with
each request (Base64-encoded in the `Authorization` header). Supported by the
ONLYOFFICE Apps MCP Server via `DOCSPACE_USERNAME` and `DOCSPACE_PASSWORD`, but
generally less secure than API keys or tokens for automated use.

### OAuth 2.0
An authorization framework that lets a user grant a third-party application
access to their account without sharing their password. The ONLYOFFICE Apps MCP Server
supports OAuth 2.0 for HTTP transports, enabling a browser-based login flow
instead of static credentials.

### Dynamic client registration
An OAuth 2.0 extension (RFC 7591) that allows an MCP client to register itself
with an authorization server at runtime, without needing a pre-configured client
ID and secret. The ONLYOFFICE Apps authorization server does not natively support this,
so the ONLYOFFICE Apps MCP Server emulates it by exposing a registration endpoint that
returns pre-configured or user-provided credentials to MCP clients.

### SSE (Server-Sent Events)
A web standard for servers to push a stream of events to a client over a single
HTTP connection. Used as an MCP transport (`sse`) and is available at `https://mcp.onlyoffice.com/sse`. It is one-directional (server → client), and currently superseded by the bi-directional Streamable HTTP for MCP use.

### Streamable HTTP
The modern MCP transport introduced in the MCP 2025-03-26 specification. Unlike
SSE, it supports full bidirectional communication over HTTP and is the preferred
transport for connecting to the remote ONLYOFFICE Apps MCP Server at
`https://mcp.onlyoffice.com/mcp`.
