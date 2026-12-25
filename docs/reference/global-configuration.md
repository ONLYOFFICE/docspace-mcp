# Global configuration

All available configuration options for the ONLYOFFICE Apps MCP server provided through environment variables, organized by their functional area.

## MCP options

The following options are used to configure the behavior of the MCP server.

### DOCSPACE_TRANSPORT

Transport protocol for MCP server communication. The `http` variant is a composite of `sse` and `streamable-http`.

> **Note:** `sse` is deprecated since MCP 2025-03-26 but remains supported for backward compatibility.

If any option is invalid, a server on an HTTP transport writes the reason to stderr and exits with code 1. A `stdio` server keeps running and returns the reason to the client on a tool call.

| | |
|---|---|
| **Type** | string (union) |
| **Default** | `stdio` |
| **Variants** | `stdio` `sse` `streamable-http` `http` |
| **Attributes** | trimmable, case-insensitive |

### DOCSPACE_DYNAMIC

Enables meta tools for dynamic tool selection. Complementary to `DOCSPACE_TOOLSETS`, `DOCSPACE_ENABLED_TOOLS`, and `DOCSPACE_DISABLED_TOOLS`.

| | |
|---|---|
| **Type** | boolean |
| **Default** | `0` (false) |
| **True** | `yes` `y` `true` `1` |
| **False** | `no` `n` `false` `0` |
| **Attributes** | trimmable, case-insensitive |
| **Transports** | all |


### DOCSPACE_TOOLSETS

Comma-separated list of toolsets to enable. Use `all` to include every available tool.

| | |
|---|---|
| **Type** | comma-separated list |
| **Default** | `all` |
| **Example** | `files,people` |
| **Attributes** | trimmable, case-insensitive |
| **Transports** | all |


### DOCSPACE_ENABLED_TOOLS

Comma-separated list of tools to explicitly enable.

| | |
|---|---|
| **Type** | comma-separated list |
| **Example** | `get_file_info,get_all_people` |
| **Attributes** | trimmable, case-insensitive |
| **Transports** | all |

### DOCSPACE_DISABLED_TOOLS

Comma-separated list of tools to explicitly disable.

| | |
|---|---|
| **Type** | comma-separated list |
| **Example** | `get_file_info,get_all_people` |
| **Attributes** | trimmable, case-insensitive |
| **Transports** | all |

### DOCSPACE_SESSION_TTL

TTL for HTTP sessions in milliseconds. Set to `0` to disable session expiration.

| | |
|---|---|
| **Type** | number |
| **Default** | `28800000` (8 hours) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse` `streamable-http` `http` |

### DOCSPACE_SESSION_INTERVAL

Interval for checking HTTP sessions for expiration in milliseconds. Set to `0` to disable session cleanup entirely.

| | |
|---|---|
| **Type** | number |
| **Default** | `240000` (4 minutes) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse` `streamable-http` `http` |

## API options

The following options are used to configure the behavior for API requests.

### DOCSPACE_USER_AGENT

User agent sent in the `User-Agent` header for API requests.

| | |
|---|---|
| **Type** | string |
| **Default** | `@onlyoffice/docspace-mcp v3.5.1` |
| **Attributes** | trimmable |
| **Transports** | all |


### DOCSPACE_BASE_URL

Base URL of the ONLYOFFICE Apps instance for API requests. Must use HTTP or HTTPS with no search parameters or hash fragments. Required if any authentication option is set.

| | |
|---|---|
| **Type** | url |
| **Example** | `https://your-instance.onlyoffice.com/` |
| **Attributes** | trimmable |
| **Transports** | all |

### DOCSPACE_AUTHORIZATION

Raw value sent in the `Authorization` header for API requests. Required for `stdio` if no other authentication option is set. Mutually exclusive with all other authentication options on HTTP transports.

| | |
|---|---|
| **Type** | string |
| **Example** | `Bearer sk-a499e...` |
| **Attributes** | sensitive, trimmable |
| **Transports** | all |

### DOCSPACE_API_KEY

Raw value sent in the `Authorization` header for API requests. 

This option is required if [`DOCSPACE_TRANSPORT`] is set to `stdio` and neither
[`DOCSPACE_AUTHORIZATION`], [`DOCSPACE_AUTH_TOKEN`], nor the
[`DOCSPACE_USERNAME`]/[`DOCSPACE_PASSWORD`] pair is set.

This option is mutually exclusive with [`DOCSPACE_AUTHORIZATION`],
[`DOCSPACE_AUTH_TOKEN`], the [`DOCSPACE_USERNAME`]/[`DOCSPACE_PASSWORD`] pair,
and the [`DOCSPACE_OAUTH_CLIENT_ID`]/[`DOCSPACE_OAUTH_CLIENT_SECRET`] pair if
[`DOCSPACE_TRANSPORT`] is set to `sse`, `streamable-http`, or `http`.

| | |
|---|---|
| **Type** | string |
| **Example** | `Bearer sk-a499e...` |
| **Attributes** | sensitive, trimmable |
| **Transports** | all |


### DOCSPACE_AUTH_TOKEN

Personal Access Token (PAT) for accessing the API. Required for `stdio` if no other authentication option is set. Mutually exclusive with all other authentication options on HTTP transports.

| | |
|---|---|
| **Type** | string |
| **Example** | `Fe4Hrgl6...` |
| **Attributes** | sensitive, trimmable |
| **Transports** | all |

### DOCSPACE_USERNAME

Username for basic authentication. Used together with `DOCSPACE_PASSWORD`. Required for `stdio` if no other authentication option is set. Mutually exclusive with all other authentication options on HTTP transports.

| | |
|---|---|
| **Type** | string |
| **Example** | `henry.milton@onlyoffice.com` |
| **Attributes** | sensitive, trimmable |
| **Transports** | all |

### DOCSPACE_PASSWORD

Password for basic authentication. Used together with `DOCSPACE_USERNAME`. 
This option is used in conjunction with [`DOCSPACE_USERNAME`].

This option is required if [`DOCSPACE_TRANSPORT`] is set to `stdio` and neither
[`DOCSPACE_AUTHORIZATION`], [`DOCSPACE_API_KEY`], nor [`DOCSPACE_AUTH_TOKEN`] is
set.

This option is mutually exclusive with [`DOCSPACE_AUTHORIZATION`],
[`DOCSPACE_API_KEY`], [`DOCSPACE_AUTH_TOKEN`], and the
[`DOCSPACE_OAUTH_CLIENT_ID`]/[`DOCSPACE_OAUTH_CLIENT_SECRET`] pair if
[`DOCSPACE_TRANSPORT`] is set to `sse`, `streamable-http`, or `http`.

| | |
|---|---|
| **Type** | string |
| **Example** | `ditgor-p...` |
| **Attributes** | sensitive, trimmable |
| **Transports** | all |


### DOCSPACE_OAUTH_BASE_URL

Base URL of the ONLYOFFICE Apps OAuth service. Must use HTTP or HTTPS with no search parameters or hash fragments. Set to an empty string to disable OAuth authentication.

| | |
|---|---|
| **Type** | url |
| **Example** | `https://oauth-instance.onlyoffice.com/` |
| **Attributes** | trimmable |
| **Transports** | `sse` `streamable-http` `http` |

### DOCSPACE_OAUTH_CLIENT_ID

Client ID of the OAuth application. Used together with `DOCSPACE_OAUTH_CLIENT_SECRET`. Set to an empty string to disable client registration. 
This option is mutually exclusive with [`DOCSPACE_AUTHORIZATION`],
[`DOCSPACE_API_KEY`], [`DOCSPACE_AUTH_TOKEN`], and the
[`DOCSPACE_USERNAME`]/[`DOCSPACE_PASSWORD`] pair if [`DOCSPACE_TRANSPORT`] is
set to `sse`, `streamable-http`, or `http`.

| | |
|---|---|
| **Type** | string |
| **Example** | `68cf0a49...` |
| **Attributes** | trimmable |
| **Transports** | `sse` `streamable-http` `http` |

### DOCSPACE_OAUTH_CLIENT_SECRET

Client secret of the OAuth application. Used together with `DOCSPACE_OAUTH_CLIENT_ID`. 
This option is mutually exclusive with [`DOCSPACE_AUTHORIZATION`],
[`DOCSPACE_API_KEY`], [`DOCSPACE_AUTH_TOKEN`], and the
[`DOCSPACE_USERNAME`]/[`DOCSPACE_PASSWORD`] pair if [`DOCSPACE_TRANSPORT`] is
set to `sse`, `streamable-http`, or `http`.

| | |
|---|---|
| **Type** | string |
| **Example** | `vEHLGi5...` |
| **Attributes** | sensitive, trimmable |
| **Transports** | `sse` `streamable-http` `http` |

## OAuth options

The following options are used to configure the behavior of the OAuth server.

### DOCSPACE_OAUTH_AUTH_TOKEN_ALGORITHM

Algorithm for signing OAuth access tokens. Used together with `DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY`. Set to an empty string to disable token signing. The ONLYOFFICE Apps token inside is encrypted in any case. Without signing, `DOCSPACE_OAUTH_AUTH_TOKEN_TTL` is not enforced: a client can change the expiration time of its token, which then works until the ONLYOFFICE Apps token inside expires or is revoked.

| | |
|---|---|
| **Type** | string (union) |
| **Default** | `HS256` |
| **Variants** | `HS256` `HS384` `HS512` |
| **Attributes** | trimmable, case-insensitive |
| **Transports** | `sse` `streamable-http` `http` |

### DOCSPACE_OAUTH_AUTH_TOKEN_TTL

TTL for OAuth access tokens in milliseconds. Set to `0` to disable token expiration.

| | |
|---|---|
| **Type** | number |
| **Default** | `3600000` (1 hour) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse` `streamable-http` `http` |

### DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY

Secret key for signing OAuth access tokens and for encrypting the ONLYOFFICE Apps tokens, authorization codes and client IDs given to clients. Tokens are signed with the key itself, and the encryption key is derived from it with HKDF-SHA256. Use a long random value, for example the output of `openssl rand -base64 32`: a weak key can be guessed offline from any issued access token, which also exposes the encrypted ONLYOFFICE Apps tokens. When empty, separate signing and encryption keys are derived from `DOCSPACE_OAUTH_CLIENT_SECRET` with HKDF-SHA256; without the client secret the key is required, even when signing is disabled. Changing the key requires all clients to register and all users to sign in again. To disable token signing, set `DOCSPACE_OAUTH_AUTH_TOKEN_ALGORITHM` to an empty string.

| | |
|---|---|
| **Type** | string |
| **Example** | `Qynnyd-b...` |
| **Attributes** | sensitive, trimmable |
| **Transports** | `sse` `streamable-http` `http` |

### DOCSPACE_OAUTH_STATE_TOKEN_ALGORITHM

Algorithm for signing OAuth state tokens. Used together with `DOCSPACE_OAUTH_STATE_TOKEN_SECRET_KEY`. Set to an empty string to disable state token signing.

| | |
|---|---|
| **Type** | string (union) |
| **Default** | `HS256` |
| **Variants** | `HS256` `HS384` `HS512` |
| **Attributes** | trimmable, case-insensitive |
| **Transports** | `sse` `streamable-http` `http` |

### DOCSPACE_OAUTH_STATE_TOKEN_TTL

TTL for OAuth state tokens in milliseconds. Set to `0` to disable token expiration.

| | |
|---|---|
| **Type** | number |
| **Default** | `3600000` (1 hour) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse` `streamable-http` `http` |

### DOCSPACE_OAUTH_STATE_TOKEN_SECRET_KEY

Secret key for signing OAuth state tokens. Used together with `DOCSPACE_OAUTH_STATE_TOKEN_ALGORITHM`. When empty, the key is derived from `DOCSPACE_OAUTH_CLIENT_SECRET` with HKDF-SHA256; without the client secret the key is required. To disable state token signing, set `DOCSPACE_OAUTH_STATE_TOKEN_ALGORITHM` to an empty string.

| | |
|---|---|
| **Type** | string |
| **Example** | `hoPkun-6...` |
| **Attributes** | sensitive, trimmable |
| **Transports** | `sse` `streamable-http` `http` |

## File operation options

The following options are used to configure how the server waits for long-running file operations to complete.

### DOCSPACE_FILE_OPERATION_INTERVAL

The interval for polling the status of in-progress file operations in milliseconds.

| | |
|---|---|
| **Type** | number |
| **Default** | `300` (300 milliseconds) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | all |

### DOCSPACE_FILE_OPERATION_TIMEOUT

The maximum time to wait for a file operation to complete in milliseconds. Set to `0` to disable the timeout.

| | |
|---|---|
| **Type** | number |
| **Default** | `3600000` (1 hour) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | all |

## Local file options

The `prepare_local_upload` and `upload_local_file` tools upload files of any format, including DOCX, XLSX, PPTX and PDF, which the `upload_file` tool cannot pass as text. They work with the `onlyoffice-apps-mcp/uploads` directory in the temporary directory of the system, for example `C:\Users\me\AppData\Local\Temp\onlyoffice-apps-mcp\uploads` on Windows or `/tmp/onlyoffice-apps-mcp/uploads` on Linux.

Every upload gets a file name of its own, so that conversations that run at the same time, even through one server, never upload each other's files, while the directory stays the same and the AI client has to be given access to it only once:

1. `prepare_local_upload` returns a new file ID and the path to save the file to, which is the directory and the ID as the file name.
2. The AI saves or copies the file to that path.
3. `upload_local_file` takes the ID of the room or folder, the file ID and the name to give the file on the portal, uploads the file and removes it from the directory.

The AI client may ask you to allow access to this directory. Allow it once: the directory stays the same for all uploads.

Files left by uploads that never happened or failed are removed by a later `prepare_local_upload` call once a day has passed since their last change. The tools refuse links that lead outside the directory and files larger than 100 MiB.

The tools are available only on the `stdio` transport, so a server shared over HTTP never reads local files and does not offer them. To turn the tools off, list them in [`DOCSPACE_DISABLED_TOOLS`](#docspace_disabled_tools).

### DOCSPACE_LOCAL_DIRECTORY_CLIENT

The absolute path, as the AI client sees it, of the host directory mounted into the Docker container as the exchange directory. A server in a container cannot share its own temporary directory with the AI client, so in the Docker image the local file tools are available only when this option is set.

Mount a separate directory for exchanging files at `/tmp/onlyoffice-apps-mcp/uploads` and pass its path on the host in this option:

```sh
docker run --interactive --rm \
  --volume "C:\Users\me\Documents\ONLYOFFICE Apps MCP:/tmp/onlyoffice-apps-mcp/uploads" \
  --env DOCSPACE_LOCAL_DIRECTORY_CLIENT="C:\Users\me\Documents\ONLYOFFICE Apps MCP" \
  onlyoffice/docspace-mcp
```

On Linux, create the directory as your own user before the first run. Docker creates a missing host directory owned by `root`, and the AI client cannot save files to it. Use `--mount` instead of `--volume`, so that a missing directory stops the container with an error instead of being created:

```sh
mkdir -p "/home/me/ONLYOFFICE Apps MCP"
docker run --interactive --rm \
  --mount "type=bind,source=/home/me/ONLYOFFICE Apps MCP,target=/tmp/onlyoffice-apps-mcp/uploads" \
  --env DOCSPACE_LOCAL_DIRECTORY_CLIENT="/home/me/ONLYOFFICE Apps MCP" \
  onlyoffice/docspace-mcp
```

The `prepare_local_upload` tool returns file paths under this path instead of the paths inside the container. The server removes uploaded files from the mounted directory, so mount a separate directory for exchanging files.

| | |
|---|---|
| **Type** | absolute path, Windows or POSIX |
| **Default** | none, the local file tools are off in the Docker image |
| **Example** | `C:\Users\me\Documents\ONLYOFFICE Apps MCP` |
| **Attributes** | trimmable |
| **Transports** | `stdio` |
| **Distributions** | Docker image |

## Server options

The following options are used to configure the behavior of the HTTP server.

### DOCSPACE_SERVER_BASE_URL

The base URL of the server.

The base URL must use HTTP or HTTPS scheme without search parameters or hash
fragments.

This option is required if [`DOCSPACE_TRANSPORT`] is set to `sse`,
`streamable-http`, or `http` and [`DOCSPACE_OAUTH_BASE_URL`] is set.

With OAuth, the origin of this URL must match the public address that MCP
clients connect to, and the endpoints must be served at the root of that origin:
a path prefix is not supported. The server accepts only this origin and its
`/mcp` and `/sse` endpoints as a resource, and rejects authorization and token
requests for any other resource with the `invalid_target` error.

The tokens given to clients are bound to this origin, so changing it requires
all users to sign in again.

| | |
|---|---|
| **Type** | url |
| **Example** | `https://mcp.example.com/` |
| **Attributes** | trimmable |
| **Transports** | `sse` `streamable-http` `http` |

### DOCSPACE_HOST

The host to bind the server to.

This option is required if [`DOCSPACE_TRANSPORT`] is set to `sse`,
`streamable-http`, or `http`.

| | |
|---|---|
| **Type** | string |
| **Default** | `127.0.0.1` |
| **Attributes** | trimmable |
| **Transports** | `sse` `streamable-http` `http` |

### DOCSPACE_PORT

The port to bind the server to.

The `0` is a special value that binds the server to a random port.

| | |
|---|---|
| **Type** | number |
| **Attributes** | trimmable |
| **Minimum** | `0` |
| **Maximum** | `65535` |
| **Default** | `8080` |
| **Transports** | `sse` `streamable-http` `http` |

### DOCSPACE_PROXY_HOPS

The number of proxy servers between the server and the client.

The `0` is a special value that indicates no proxy servers are used.

| | |
|---|---|
| **Type** | number |
| **Attributes** | trimmable |
| **Minimum** | `0` |
| **Default** | `0` |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_OPENAI_APPS_CHALLENGE

The domain verification token to serve at the
`/.well-known/openai-apps-challenge` endpoint.

OpenAI requires this token to verify the domain of the MCP server when
submitting a plugin to the OpenAI plugin directory. The endpoint responds with
the token as plain text. If the token is not set, the endpoint is disabled.

| | |
|---|---|
| **Type** | string |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_ALLOWED_ORIGINS

The list of allowed origin hostnames for requests to MCP endpoints (e.g.,
`/sse`, `/messages`, `/mcp`).

Browsers send the `Origin` header with their requests. The server rejects a
request with `403 Forbidden` when the hostname of its `Origin` header is not
allowed or the header cannot be parsed, so web pages on other sites cannot
call tools. Besides the hostnames in this list, the server allows the
hostnames of the origins listed in [`DOCSPACE_SERVER_CORS_MCP_ORIGIN`], so a
browser-based MCP client needs its origin listed only there. Requests without
the `Origin` header, which MCP clients other than browsers send, are not
affected. Hostnames are compared without the scheme and port. A client that
runs as a browser extension sends its extension ID as the hostname: list the ID
to allow one extension, or an entry of the form `<scheme>://*`, such as
`moz-extension://*`, to allow every extension of that browser. An empty list disables the check, even for the origins listed in
[`DOCSPACE_SERVER_CORS_MCP_ORIGIN`].

| | |
|---|---|
| **Type** | list |
| **Attributes** | trimmable |
| **Default** | `localhost,127.0.0.1,[::1]` |
| **Example** | `example.com,another-example.com` |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_CORS_MCP_ORIGIN

The list of allowed origins to include in the `Access-Control-Allow-Origin`
header for CORS requests to MCP endpoints (e.g., `/sse`, `/messages`, `/mcp`).

The hostnames of the listed origins are also allowed by
[`DOCSPACE_SERVER_ALLOWED_ORIGINS`]. The value `*` adds no hostnames: with it,
the server responds to CORS requests from any origin, but still rejects
requests from origins that [`DOCSPACE_SERVER_ALLOWED_ORIGINS`] does not allow.

| | |
|---|---|
| **Type** | list |
| **Attributes** | trimmable |
| **Default** | `*` |
| **Example** | `https://example.com,https://another-example.com` |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_CORS_MCP_MAX_AGE

The maximum age in milliseconds to include in the `Access-Control-Max-Age`
header for CORS requests to MCP endpoints (e.g., `/sse`, `/messages`, `/mcp`).

The value `0` is a special value that omits the `Access-Control-Max-Age` header
from the response.

| | |
|---|---|
| **Type** | number |
| **Attributes** | trimmable |
| **Minimum** | `0` |
| **Default** | `86400000` (1 day) |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_CORS_OAUTH_ORIGIN

The list of allowed origins to include in the `Access-Control-Allow-Origin`
header for CORS requests to OAuth endpoints (e.g.,
`/.well-known/oauth-authorization-server`, `/oauth/token`, etc).

| | |
|---|---|
| **Type** | list |
| **Attributes** | trimmable |
| **Default** | `*` |
| **Example** | `https://example.com,https://another-example.com` |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_CORS_OAUTH_MAX_AGE

The maximum age in milliseconds to include in the `Access-Control-Max-Age`
header for CORS requests to OAuth endpoints (e.g.,
`/.well-known/oauth-authorization-server`, `/oauth/token`, etc). Set to `0` to omit the header entirely.

| | |
|---|---|
| **Type** | number |
| **Default** | `86400000` (1 day) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_MCP_CAPACITY

Maximum number of requests allowed per window for MCP endpoints (e.g.,
`/sse`, `/messages`, `/mcp`). Set to `0` to disable the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `1000` |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_MCP_WINDOW

Time window in milliseconds for the rate limit on MCP endpoints. Set to `0` to disable the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `1000` (1 second) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse` `streamable-http` `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_SERVER_METADATA_CAPACITY

The maximum number of requests allowed per window for the OAuth server metadata
endpoint (`/.well-known/oauth-authorization-server`).

The `0` is a special value that disables the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `200` |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_SERVER_METADATA_WINDOW

The time window in milliseconds for the rate limit for the OAuth server metadata
endpoint (`/.well-known/oauth-authorization-server`).

The `0` is a special value that disables the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `60000` (1 minute) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_RESOURCE_METADATA_CAPACITY

The maximum number of requests allowed per window for the OAuth resource
metadata endpoint (`/.well-known/oauth-protected-resource`).

The `0` is a special value that disables the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `200` |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_RESOURCE_METADATA_WINDOW

The time window in milliseconds for the rate limit for the OAuth resource
metadata endpoint (`/.well-known/oauth-protected-resource`).

The `0` is a special value that disables the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `60000` (1 minute) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_AUTHORIZE_CAPACITY

The maximum number of requests allowed per window for the OAuth authorization
endpoint (`/oauth/authorize`) and, separately, for the consent form
(`/oauth/consent`).

The `0` is a special value that disables the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `200` |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_AUTHORIZE_WINDOW

The time window in milliseconds for the rate limits for the OAuth authorization
endpoint (`/oauth/authorize`) and the consent form (`/oauth/consent`).

The `0` is a special value that disables the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `60000` (1 minute) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_CALLBACK_CAPACITY

The maximum number of requests allowed per window for the OAuth callback
endpoint (`/oauth/callback`).

The `0` is a special value that disables the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `200` |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_CALLBACK_WINDOW

The time window in milliseconds for the rate limit for the OAuth callback
endpoint (`/oauth/callback`).

The `0` is a special value that disables the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `60000` (1 minute) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_INTROSPECT_CAPACITY

The maximum number of requests allowed per window for the OAuth introspection
endpoint (`/oauth/introspect`).

The `0` is a special value that disables the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `10` |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_INTROSPECT_WINDOW

The time window in milliseconds for the rate limit for the OAuth introspection
endpoint (`/oauth/introspect`).

The `0` is a special value that disables the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `60000` (1 minute) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_REGISTER_CAPACITY

The maximum number of requests allowed per window for the OAuth client
registration endpoint (`/oauth/register`).

The `0` is a special value that disables the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `10` |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_REGISTER_WINDOW

The time window in milliseconds for the rate limit for the OAuth client
registration endpoint (`/oauth/register`).

The `0` is a special value that disables the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `60000` (1 minute) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_REVOKE_CAPACITY

The maximum number of requests allowed per window for the OAuth token revocation
endpoint (`/oauth/revoke`).

The `0` is a special value that disables the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `10` |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_REVOKE_WINDOW

Time window in milliseconds for the rate limit on the OAuth token revocation endpoint (`/oauth/revoke`). Set to `0` to disable the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `60000` (1 minute) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_TOKEN_CAPACITY

Maximum number of requests allowed per window for the OAuth token endpoint. Set to `0` to disable the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `10` |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_SERVER_RATE_LIMITS_OAUTH_TOKEN_WINDOW

Time window in milliseconds for the rate limit on the OAuth token endpoint (`/oauth/token`). Set to `0` to disable the rate limit.

| | |
|---|---|
| **Type** | number |
| **Default** | `60000` (1 minute) |
| **Minimum** | `0` |
| **Attributes** | trimmable |
| **Transports** | `sse`, `streamable-http`, `http` |

## Request options

The following options are used to configure the behavior of incoming requests.

### DOCSPACE_REQUEST_QUERY

Controls whether the server accepts configuration via query parameters in incoming requests.

| | |
|---|---|
| **Type** | boolean |
| **Default** | `1` (true) |
| **True** | `yes` `y` `true` `1` |
| **False** | `no` `n` `false` `0` |
| **Attributes** | trimmable, case-insensitive |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_REQUEST_AUTHORIZATION_HEADER

Controls whether the server checks for the `Authorization` header in incoming requests.

| | |
|---|---|
| **Type** | boolean |
| **Default** | `1` (true) |
| **True** | `yes` `y` `true` `1` |
| **False** | `no` `n` `false` `0` |
| **Attributes** | trimmable, case-insensitive |
| **Transports** | `sse`, `streamable-http`, `http` |

### DOCSPACE_REQUEST_HEADER_PREFIX

Prefix for custom configuration headers. Set to an empty string to disable custom configuration headers.

| | |
|---|---|
| **Type** | string |
| **Default** | `X-Mcp-` |
| **Attributes** | trimmable, lowercase |
| **Transports** | `sse`, `streamable-http`, `http` |

## Examples

The following examples demonstrate common configuration scenarios for different
use cases and deployment environments.

### stdio with API key

This configuration uses the default stdio transport with API key
authentication. In this shared authentication model, all requests are
associated with the API key owner.

```ini
DOCSPACE_BASE_URL=https://your-instance.onlyoffice.com/
DOCSPACE_API_KEY=sk-a499e...
```

### stdio with custom tool selection

This configuration uses the default stdio transport with API key
authentication and restricts the available tools to a specific set. In this
shared authentication model, all requests are associated with the API key owner.

```ini
DOCSPACE_TOOLSETS=files
DOCSPACE_ENABLED_TOOLS=get_all_people
DOCSPACE_DISABLED_TOOLS=delete_file,delete_folder
DOCSPACE_BASE_URL=https://your-instance.onlyoffice.com/
DOCSPACE_API_KEY=sk-a499e...
```

### Local HTTP server with meta tools

This configuration uses HTTP transport with API key authentication and enables
meta tools. In this shared authentication model, all requests are associated
with the API key owner.

```ini
DOCSPACE_TRANSPORT=http
DOCSPACE_DYNAMIC=1
DOCSPACE_BASE_URL=https://your-instance.onlyoffice.com/
DOCSPACE_API_KEY=sk-a499e...
```

### Local HTTP server with session management

This configuration uses HTTP transport with API key authentication and custom
session management. It configures shorter session lifetimes and more frequent
cleanup intervals. In this shared authentication model, all requests are
associated with the API key owner.

```ini
DOCSPACE_TRANSPORT=http
DOCSPACE_BASE_URL=https://your-instance.onlyoffice.com/
DOCSPACE_API_KEY=sk-a499e...
DOCSPACE_SESSION_TTL=14400000 # 4 hours
DOCSPACE_SESSION_INTERVAL=120000 # 2 minutes
```

### Network-accessible HTTP server with CORS

This configuration uses HTTP transport with API key authentication and custom
CORS options. It restricts the allowed origins for CORS requests to a specific
set of domains, which also allows these domains to send requests. In this shared
authentication model, all requests are associated with the API key owner.

```ini
DOCSPACE_TRANSPORT=http
DOCSPACE_BASE_URL=https://your-instance.onlyoffice.com/
DOCSPACE_API_KEY=sk-a499e...
DOCSPACE_HOST=0.0.0.0
DOCSPACE_SERVER_CORS_MCP_ORIGIN=https://example.com,https://another-example.com
DOCSPACE_SERVER_CORS_MCP_MAX_AGE=1800000 # 30 minutes
```

<!-- Definitions -->

[`DOCSPACE_TRANSPORT`]: #docspace_transport
[`DOCSPACE_TOOLSETS`]: #docspace_toolsets
[`DOCSPACE_ENABLED_TOOLS`]: #docspace_enabled_tools
[`DOCSPACE_DISABLED_TOOLS`]: #docspace_disabled_tools
[`DOCSPACE_AUTHORIZATION`]: #docspace_authorization
[`DOCSPACE_API_KEY`]: #docspace_api_key
[`DOCSPACE_AUTH_TOKEN`]: #docspace_auth_token
[`DOCSPACE_USERNAME`]: #docspace_username
[`DOCSPACE_PASSWORD`]: #docspace_password
[`DOCSPACE_OAUTH_BASE_URL`]: #docspace_oauth_base_url
[`DOCSPACE_OAUTH_CLIENT_ID`]: #docspace_oauth_client_id
[`DOCSPACE_OAUTH_CLIENT_SECRET`]: #docspace_oauth_client_secret
[`DOCSPACE_OAUTH_AUTH_TOKEN_ALGORITHM`]: #docspace_oauth_auth_token_algorithm
[`DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY`]: #docspace_oauth_auth_token_secret_key
[`DOCSPACE_OAUTH_STATE_TOKEN_ALGORITHM`]: #docspace_oauth_state_token_algorithm
[`DOCSPACE_OAUTH_STATE_TOKEN_SECRET_KEY`]: #docspace_oauth_state_token_secret_key
[`DOCSPACE_SERVER_ALLOWED_ORIGINS`]: #docspace_server_allowed_origins
[`DOCSPACE_SERVER_CORS_MCP_ORIGIN`]: #docspace_server_cors_mcp_origin
[`DOCSPACE_REQUEST_QUERY`]: #docspace_request_query
