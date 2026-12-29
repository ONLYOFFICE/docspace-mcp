# Changelog

This document records all notable changes to the project, following the [Keep a
Changelog] format and adhering to [Semantic Versioning].

## [3.6.0] - 2026-12-28

### Upgrade notes

This version contains security fixes that change the behavior of HTTP servers,
mostly those with OAuth. Before upgrading such a server:

- With OAuth, make sure that the origin of [`DOCSPACE_SERVER_BASE_URL`] matches
  the public address of the server. Otherwise, clients that send `resource` get
  `invalid_target` and cannot sign in.
- With OAuth, set [`DOCSPACE_OAUTH_CLIENT_SECRET`] or
  [`DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY`], even if the signing of access tokens
  is disabled.
- Check that the configuration is valid and that all base URLs use HTTP or HTTPS.
  A server with an invalid configuration now exits with code 1.

After upgrading a server with OAuth:

- Access tokens issued earlier are rejected. Clients have to refresh them or sign
  in again. Refresh tokens issued earlier are still accepted.
- Clients without a client secret must use PKCE with the `S256` method, and
  dynamic registration requires valid `redirect_uris`.
- Users need cookies enabled in the browser to sign in.

### Changed

- Reject OAuth authorization requests whose `redirect_uri` is not a valid URL,
  uses the `javascript`, `data`, `vbscript`, `file`, `blob`, `ftp`, `ws` or
  `wss` scheme, or uses HTTP with a host other than a loopback address, because
  the MCP specification requires HTTPS for such addresses. Custom URL schemes of
  applications, such as `cursor://` or `vscode://`, are still accepted. The OAuth
  callback endpoint applies the same check before redirecting to the client
  ([0257f13], [8231c22], [ca7747f]).
- Reject a `redirect_uri` with a fragment in OAuth registration and authorization
  requests, as [RFC 6749] requires ([d85c2f2]).
- Reject OAuth access tokens that were issued before this version, because they
  have no audience. Clients have to refresh the token or sign in again
  ([0257f13]).
- Require PKCE with the `S256` method from OAuth clients that connect without a
  client secret. Dynamically registered clients that omit it are rejected with
  `invalid_request` before the consent page
  ([34e3afb], [6055e36]).
- Reject OAuth authorization requests with a `code_challenge` whose
  `code_challenge_method` is missing or is not `S256`, including `plain`, for all
  clients. Token requests with a `code_verifier` that does not match the
  [RFC 7636] format are rejected as well ([34e3afb], [f315fae]).
- Require cookies for the OAuth sign-in and complete it only in the browser where
  access was allowed on the consent page ([72aafaf]). A browser keeps up to 10
  unfinished sign-ins. Starting another one cancels the oldest, so that the
  cookies of abandoned sign-ins do not exceed the header size limit
  ([be21349]).
- Require [`DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY`] or
  [`DOCSPACE_OAUTH_CLIENT_SECRET`] when OAuth is enabled, even if the signing of
  access tokens is disabled, because the key is also used for encryption
  ([34e3afb]).
- Give each dynamically registered OAuth client its own client ID instead of the
  shared one, and reject registration without valid `redirect_uris`. These client
  IDs stop working when the encryption key or the origin of
  [`DOCSPACE_SERVER_BASE_URL`] changes. Clients then get `invalid_client` and have
  to register again. The shared client ID is still accepted and logged as a
  warning, and a future version will reject it ([7068e31]).
- Add the endpoint, the `User-Agent` and the origin of the `redirect_uri`, when it
  is known, to the log warnings about OAuth requests with the shared client ID or
  without `resource`. The latter also tell whether the client is registered, uses
  the shared client ID or its own OAuth application ([f70f4d8], [25f8d91]).
- Log a warning when a client exchanges a refresh token issued before this
  version. Such tokens are accepted temporarily: a future version, released at
  least 60 days after this one, will reject them, and clients that still use them
  will have to sign in again. By default, ONLYOFFICE Apps refresh tokens expire
  after 60 days ([4f32d6e]).
- Add the `iss` parameter ([RFC 9207]) to the OAuth authorization response
  ([34e3afb]).

### Fixed

- Fix returning error instead of inactive status from the OAuth introspect
  endpoint when the token is invalid, including tokens issued before this
  version ([4846e85]).
- Fix returning a JSON error from the OAuth callback endpoint when the user denies
  access in ONLYOFFICE Apps or the sign-in fails there. After this and after a
  refusal on the consent page, a registered client gets the error with the `iss`
  parameter: automatically on a loopback address, and through a link on the page
  on other addresses ([258daa7]).
- Return the error and its description to a registered client in the same way when
  its OAuth authorization request is rejected because of `response_type`,
  `resource`, PKCE or a too long `state`. An unsupported `response_type` is now
  rejected with `unsupported_response_type`. Other clients still get a JSON error
  in the browser ([8085910], [43cf99d]).
- Fix losing the query parameters of the client `redirect_uri` in the OAuth
  authorization response ([486b273]).
- Fix an error 500 in ONLYOFFICE Apps after the OAuth sign-in when the
  `redirect_uri` and `state` of the client are too long. Such requests are now
  rejected with `invalid_request` before the consent page
  ([86599bf]).
- Fix returning the requested `token_endpoint_auth_method` and `client_secret` in
  the OAuth registration response, although the server does not issue a secret.
  Clients that requested `client_secret_basic` could fail to obtain a token. The
  method in the response is now always `none` ([d581403]).
- Fix starting on the stdio transport without any message when the configuration
  of an HTTP server is invalid. The server now writes the reason to stderr and
  exits with code 1. An unknown value of [`DOCSPACE_TRANSPORT`] is handled in the
  same way. The same applies to an invalid value of `DOCSPACE_INTERNAL` and to any
  invalid option when it is enabled. On stdio, the client still gets the reason on
  a tool call ([2b5dd29], [8b58c23], [839e34f]).
- Fix rejecting an empty value and surrounding spaces in [`DOCSPACE_TRANSPORT`].
  An empty value now means the default, `stdio`
  ([ef644ae]).
- Fix accepting base URLs with a scheme other than HTTP or HTTPS in
  [`DOCSPACE_BASE_URL`], [`DOCSPACE_OAUTH_BASE_URL`],
  [`DOCSPACE_SERVER_BASE_URL`], the `base_url` query parameter and the
  `X-Mcp-Base-Url` header ([8e27c54]).
- Fix failing to connect from MCP clients that run in a browser, such as MCP
  Inspector with a direct connection. The `MCP-Protocol-Version` header, which
  clients send after the initialization, is now allowed in CORS requests
  ([c013032]).
- Fix responding with 400 instead of 401 to requests that specify a base URL in
  the `base_url` query parameter or the `X-Mcp-Base-Url` header but have no
  credentials. The response now has the `WWW-Authenticate: Bearer` header, so that
  clients that first connect without a key can tell that one is required
  ([fc00c48]).
- Fix the API key not being marked as sensitive in the MCP bundle (`.mcpb`), so
  that applications such as Claude Desktop showed it as plain text in the
  extension settings ([c215c2b]).

### Security

- Encrypt the ONLYOFFICE Apps access and refresh tokens given to OAuth clients.
  Before, a client could extract them and call the ONLYOFFICE Apps API directly,
  bypassing the expiration and audience of the MCP token. Refresh tokens issued
  before this version are still accepted and replaced with encrypted ones
  ([34e3afb]).
- Issue own OAuth authorization codes, which expire in 5 minutes and are bound
  to the client, the `redirect_uri` and the PKCE challenge. Before, the server
  announced PKCE but did not check it, so an intercepted code could be exchanged
  for a token
  ([34e3afb]).
- Show a consent page with the address of the client before the OAuth sign-in in
  ONLYOFFICE Apps, and complete the sign-in only in the browser where access was
  allowed. Before, a link to `/oauth/authorize` with the `redirect_uri` of an
  attacker sent them the authorization code of a user who had already connected
  the server. All versions with OAuth, since 3.1.0, are affected. For custom URL
  schemes, the page shows the full address, because some of them open websites,
  for example `microsoft-edge:https://example.com`. The page and the
  `/oauth/authorize` endpoint are not available to other sites through CORS
  ([72aafaf], [03f4a3f]).
- Check the `resource` parameter ([RFC 8707]) of OAuth authorization and token
  requests, including refresh token requests, and reject a resource other than
  this server with `invalid_target`. Before, a malicious MCP server that
  declared this server as its authorization server could obtain a token of the
  user who connected to it. A resource is accepted when it is the origin of
  [`DOCSPACE_SERVER_BASE_URL`] or its `/mcp` or `/sse` endpoint, so the option
  must match the public address of the server. Requests without `resource` are
  still accepted and logged as a warning. This does not protect clients that
  omit `resource`, for example when a malicious MCP server has no protected
  resource metadata. Only the client can detect this, by validating the issuer
  of the authorization server ([0257f13]).
- Accept only the redirect URIs that the OAuth client registered. They must match
  exactly, except for the port of loopback addresses. Before, any address was
  accepted for any client. Clients with the shared client ID or with their own
  OAuth application are not checked ([7068e31]).
- Bind OAuth refresh tokens to the client they were issued to and reject them from
  other clients with `invalid_grant`. Before, a refresh token was accepted with
  any client ID. Refresh tokens issued before this version are not bound until
  they are refreshed ([ceadba7]).
- Reject the revocation of OAuth tokens issued to another client with
  `invalid_grant`. Before, a client could revoke any token it knew. Tokens issued
  before this version can still be revoked by any client ([65f959a]).
- Hide the `code` and `state` query parameters in the request log. Before, the log
  contained the ONLYOFFICE Apps authorization codes, and anyone with access to it
  could use a code that was not exchanged yet to obtain the tokens of the user
  ([fa176af]).
- Use PKCE between this server and ONLYOFFICE Apps, so that an ONLYOFFICE Apps
  authorization code works only in the sign-in it was issued for. Before, an
  attacker who obtained a code that was not exchanged yet could use it in their
  own sign-in and receive the tokens of the user ([27654dc]).
- Issue OAuth access tokens with the server as the audience and accept only
  tokens with this audience ([0257f13]).

## [3.5.1] - 2026-12-21

### Changed

- Describe in `get_rooms_folder` that it lists the rooms of the Rooms section
  and which sections `searchArea` switches to. The OpenAI plugin directory
  flagged the former description, "Get the 'Rooms' folder", as unclear
  ([2ec43f6]).

## [3.5.0] - 2026-12-07

### Added

- Add the `prepare_local_upload` and `upload_local_file` tools to the `files`
  toolset. They upload a file of any format, including binary, from the
  computer the server runs on through a chunked upload session, so files no
  longer have to pass through the model as text. The tools are available only
  on the stdio transport. `prepare_local_upload` returns a new file ID and
  the path to save the file to in `onlyoffice-apps-mcp/uploads` in the
  temporary directory of the system, with the ID as the file name, so
  conversations that run at the same time never upload each other's files,
  and the AI client is given access to one directory only once.
  `upload_local_file` takes the folder ID, the file ID and the name to give
  the file, like `upload_file` takes the folder ID and the file name, and
  removes the local file once it is uploaded. Files of abandoned uploads are
  removed by a later `prepare_local_upload` call once they are a day old.
  Symbolic links that lead outside the directory, hard links and files larger
  than 100 MiB are refused, even when the file is replaced with a link after
  the check. In the Docker image the tools are available only when a host
  directory is mounted as the uploads directory and its host path is passed
  in the new `DOCSPACE_LOCAL_DIRECTORY_CLIENT` option, under which
  `prepare_local_upload` returns the file paths ([6b23e2e]).
- Support form spaces of the Forms app, called Form Filling rooms before
  ONLYOFFICE Apps 4.0, in the `rooms` toolset. Since 4.0 the portal lists them
  only in the Forms app, so `get_rooms_folder` did not find them by default,
  even a form space the assistant had just created. `get_rooms_folder` now
  accepts the `Forms` and `FormTemplates` search areas. `create_room` and
  `update_room` take the `saveFormAsXLSX` option, which sets whether a form
  space collects the results of filled forms into an XLSX spreadsheet. The
  descriptions of the room type and of the form space access levels follow
  the Forms app. In other rooms, Form filler is described as viewing, form
  filling, reviewing and commenting, as in the ONLYOFFICE Apps client
  ([803c1a4]).

### Changed

- Refer to the "My documents" section as "Files" in the `get_my_folder` tool
  descriptions, mentioning the former name, and in the documentation. The tool
  name remains unchanged ([932fe9e]).
- Mention the "Files" section in the `folders` toolset description, so that
  models look for the `get_my_folder` tool there rather than in the `files`
  toolset ([19d74f0]).
- Add the `offset` and `limit` parameters to the `download_file_as_text` tool
  and truncate large text, so the response does not exceed client size limits
  ([69cd570]).
- Send upload chunks as `application/octet-stream` instead of `text/plain`,
  since they may now carry binary content ([6b23e2e]).
- Add the "ONLYOFFICE Apps" title to the MCP Registry entry, so the registry
  shows the server under the product name rather than its
  `io.github.ONLYOFFICE/docspace` identifier, which remains unchanged. The
  entry and the MCP bundle now share the plugin description, and the entry
  links to the ONLYOFFICE website ([3dbe135]).
- Refer to the "My documents" section as "Files" in the long description of
  the plugin for Codex and the ChatGPT desktop app, and mention form spaces
  there ([e793918]).
- List only the names of the access levels in the `access` parameter of the
  `set_room_security` tool and refer to the `get_room_access_levels` tool for
  the levels available in the room and their descriptions, since they depend
  on the room type ([b4836b9]).
- Name the room manager access level "Room manager" instead of "Room manager
  (Paid)" in the tool schemas ([f385096]).

### Fixed

- Do not mark tool input options with default values, such as `roomType` of
  the `create_room` tool and `count` of the listing filters, as required in
  the published input schemas ([5edb220]).
- Do not forbid additional properties in the published tool input schemas.
  Unknown arguments were always ignored rather than rejected, so declaring
  `additionalProperties: false` did not match the actual behavior ([050e932]).
- List the allowed values as `enum` in the published tool input schemas, such
  as `fields` of the listing filters, instead of only in the descriptions.
  Output schemas still omit `enum`, so that clients do not reject values added
  to the API later ([41ea974]).
- Do not run a tool call that the client cancels before its handler starts.
  A request signal that had already aborted was not passed on, so the call
  still reached the portal ([5daa233]).
- Accept the `toolsets`, `enabled_tools` and `disabled_tools` query parameters.
  They were checked against an empty list of allowed values, so any value was
  rejected and the session was not created. They now accept the same values as
  the `X-Mcp-Toolsets`, `X-Mcp-Enabled-Tools` and `X-Mcp-Disabled-Tools`
  headers ([f54d135]).
- Limit the tools of a session to the toolsets in the `toolsets` query
  parameter or the `X-Mcp-Toolsets` header. When the request did not set
  enabled tools, every tool of the global configuration was added back. Also,
  a requested toolset no longer brings back tools disabled in
  `DOCSPACE_DISABLED_TOOLS`, which HTTP sessions did not respect even without
  request settings. Both regressed in version 3.1.0 ([cabffba]).
- Accept `all` in the `toolsets` query parameter and the `X-Mcp-Toolsets`
  header whatever toolsets the global configuration enables. It now includes
  every toolset available globally. Before, it was rejected and the session
  was not created unless `DOCSPACE_TOOLSETS` was `all` ([fcbdf2f]).
- Pass the `culture` option of the `set_room_security` tool to ONLYOFFICE Apps,
  so the invitation email to people invited by email who have not joined the
  portal yet uses the requested language rather than the portal language.
  People already on the portal get the email in the language of their profile
  whatever the option. The tool accepted the option but never sent it. Its
  description now gives the expected format, such as `en-US`, and which emails
  the option applies to ([7e5e282], [5e0cf25]).
- Send `Templates` instead of `Template` in the `searchArea` filter of the
  `get_rooms_folder` tool. ONLYOFFICE Apps rejected `Template`, so room
  templates could not be listed. The filter now describes each search area.
  The `searchArea` filter of `get_folder_content` accepts the same values, and
  also `Forms` and `FormTemplates` ([84df380]).
- Accept a repeated `initialize` request on the same connection instead of
  rejecting it with "Client capabilities are locked", which broke clients that
  retry the handshake, such as the ONLYOFFICE AI plugin started through `npx`
  ([03e75ee]).
- Mark the `move_batch_items` tool as destructive. Moving removes items from
  their folder and gives them the access rights of the destination room, so it
  is not an additive update ([8b58db4]).
- Mark the `copy_batch_items`, `move_batch_items` and `upload_file` tools as
  open-world, since each one can place files in a public room that is available
  without signing in ([a398d20]).
- Describe the `folderIds` option of the `move_batch_items` tool as the folders
  to move. It was described as the folders to move the items to, so a model
  could pass the destination folder in it and move that folder instead
  ([ba8ed7f]).
- Make the SSE transport work. Since it was added in version 3.0.0, the server
  had answered every message with `400 Bad Request`, because it expected the
  session ID in the `Mcp-Session-Id` header rather than in the `sessionId`
  parameter of the URL it gives to the client, and read the request body twice.
  Tool calls are also no longer aborted once their message is accepted. The
  session ID in the URL is not written to the log ([352a778]).

### Security

- Bind HTTP sessions to the user who created them. A request with valid
  credentials of one user and the `Mcp-Session-Id` of another user's session
  was executed with the credentials of the session, so a user who knew the ID
  could act as its owner, read its event stream and close it. Such requests are
  now answered with `404 Not Found`, as for a session that does not exist. With
  OAuth, the user is identified by the subject and the audience of the token,
  and the session uses the token of the latest request, so tools no longer fail
  with `401 Unauthorized` after the client refreshes the token. With other
  credentials, a session accepts only the credentials it was created with.
  Session IDs are written to the log as a short hash
  ([a38556f]).
- Add the `DOCSPACE_SERVER_ALLOWED_ORIGINS` option, which rejects requests to
  the MCP endpoints with `403 Forbidden` when the hostname of their `Origin`
  header is not allowed, as the MCP specification requires. With the HTTP
  transport and server credentials, any web page opened in a browser that
  could reach the server could call tools as the owner of those credentials
  and read the results, because the default of
  `DOCSPACE_SERVER_CORS_MCP_ORIGIN` is `*`. By default only `localhost`,
  `127.0.0.1` and `[::1]` are allowed, and the hostnames of the origins listed
  in `DOCSPACE_SERVER_CORS_MCP_ORIGIN` are allowed as well, as in
  `createMcpHandler` of Cloudflare Agents. Requests without the `Origin`
  header, which MCP clients other than browsers send, are not affected
  ([09acf2d]).
- Derive the keys for signing OAuth auth and state tokens from
  `DOCSPACE_OAUTH_CLIENT_SECRET` with HKDF-SHA256 when
  `DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY` or
  `DOCSPACE_OAUTH_STATE_TOKEN_SECRET_KEY` is not set, as the OAuth proxy of
  FastMCP does. Both keys default to an empty string, and with an empty key the
  server silently signed and verified these tokens with the `none` algorithm,
  so anyone could forge them. Without the client secret the server now refuses
  to start until the keys are set. Signing is disabled only when the algorithm
  is set to an empty string ([1603b2d]).
- Update the dependencies bundled into the server to address known
  vulnerabilities: `@modelcontextprotocol/sdk` to v1.32.2, `express` to
  v5.3.0, `express-rate-limit` to v8.7.5 and `zod` to v4.6.7, and their
  dependencies `body-parser` to v2.4.0, `qs` to v6.17.2, `ip-address` to
  v10.7.7 and `fast-uri` to v3.1.9 ([4f7a171]).

## [3.4.1] - 2026-11-19

### Changed

- Clarify the descriptions of the `update_room` and `update_file` tools, which
  only rename the item ([07a4fa8]).

## [3.4.0] - 2026-11-02

### Added

- Add the `DOCSPACE_SERVER_OPENAI_APPS_CHALLENGE` option that serves the OpenAI
  domain verification token at the `/.well-known/openai-apps-challenge`
  endpoint ([f8f48ee]).
- Add the `onlyoffice-apps` plugin in the `plugin/` directory, which connects
  this server to Claude Code, Codex, and other clients that support Agent
  Plugins ([2957e91]).

### Changed

- Add the `title` annotation to all tools ([cba703e]).
- Add the top-level `title` field to all tools, alongside the `title`
  annotation, for clients that read the display name from MCP 2025-06-18
  ([b85f489]).
- Mark the `create_room` tool as open-world, since it creates a public room by
  default, and mark the `archive_room` tool as destructive, since this server
  cannot unarchive a room ([02a41d7]).

## [3.3.1] - 2026-10-30

### Security

- Update Node.js to v24.22.2 in the toolchain and OCI image to address the
  Brotli decoder out-of-bounds write in Node.js, CVE-2026-111497, also known as
  Node2Shell ([b9551bb]).

## [3.3.0] - 2026-10-09

### Changed

- Add the `openWorldHint` annotation to all tools and mark the `archive_room`,
  `copy_batch_items`, `move_batch_items` and `upload_file` tools as
  non-destructive ([bac7e04]).
- Update `@modelcontextprotocol/sdk` to v1.31.0 ([35af45a]).
- Update `ajv` to v8.20.0 ([35af45a]).
- Update `express-rate-limit` to v8.7.0 ([35af45a]).
- Update `zod` to v4.6.5 ([35af45a]).
- Rename the product from ONLYOFFICE DocSpace to ONLYOFFICE Apps in the
  documentation, option descriptions, and distributed metadata files. The
  package name, OCI image name, MCP registry name, extension name, and
  `DOCSPACE_*` options remain unchanged, so existing configurations continue to
  work ([084ab40]).
- Add the `onlyoffice-apps` keyword to the package and extension metadata
  ([a1cdc95]).
- Rename the server key in client configuration examples from
  `onlyoffice-docspace` to `onlyoffice-apps`. Existing configurations with the
  previous key continue to work ([8204500]).

### Removed

- Remove choices from toolsets, enabled tools and disabled tools in distributed
  metadata files ([cd38376]).

### Fixed

- Fix environment variable for proxy hops in distributed metadata files
  ([cd38376]).
- Add missing option for allowed headers in distributed metadata files
  ([cd38376]).
- Use the issuer identifier instead of the authorization endpoint in the
  `authorization_servers` field of the protected resource metadata ([d0d74ce]).
- Serve the authorization server and protected resource metadata only at their
  exact paths, instead of at any of their nested paths ([7444a56]).

## [3.2.0] - 2026-03-18

### Added

- Add tool annotations ([01bc863]).
- Add the `DOCSPACE_SERVER_ALLOWED_HOSTNAMES` option ([f7be9cc]).

### Changed

- Update `express` to v5.2.1 ([1da5a12]).
- Update `express-rate-limit` to v8.2.1 ([1da5a12]).
- Update `jsonwebtoken` to v9.0.3 ([1da5a12]).
- Update Node.js to v24.11.1 in OCI image ([02b1525]).
- Change project license from Apache 2.0 to MIT ([b6a3923]).
- Update `cors` to v2.8.6 ([382ebec]).
- Update `zod` to v4.3.6 ([c045998]).
- Update `@modelcontextprotocol/sdk` to v1.25.3 ([fc3aedb]).

### Removed

- Remove `enum` from output schemas ([ed5a178]).

### Fixed

- Fix validation of custom headers for username and password ([9abb089]).
- Fix not setting the wildcard `Access-Control-Allow-Origin` header ([b8d39d4]).
- Fix not exposing the `RateLimit-Policy` header ([a8aae98]).
- Move authentication middleware after guard-like middlewares in OAuth server
  ([84ab292]).
- Fix edge-case calculation of `expires_in` in OAuth token response ([f32f02f]).
- Fix parsing of the `Authorization` header for OAuth server endpoints
  ([3c9432c]).
- Fix setting of the `WWW-Authenticate` header in OAuth server authorization
  ([54b90c5]).
- Fix unwrapping of the access token in the OAuth revocation endpoint
  ([f03c714]).
- Fix proxying of the not-before timestamp from the upstream OAuth service
  ([658ffae]).
- Fix `scope` field type in the OAuth refresh token request schema ([a733d43]).
- Fix incorrect error status returned by the OAuth middleware when the
  authorization token is invalid ([38a3a75]).
- Fix proxying of errors from the upstream OAuth service ([38a3a75]).
- Fix incorrect error status returned by the OAuth callback endpoint when the
  state token is invalid ([38a3a75]).
- Fix returning error instead of success response from the OAuth introspect
  endpoint when the token is not yet valid or expired ([38a3a75]).
- Fix incorrect error status returned by the OAuth introspect endpoint when the
  token is invalid ([38a3a75]).
- Fix returning empty error when the upstream OAuth server responds without or
  with invalid Content-Type header ([5c52ebe]).
- Fix not setting the `logging/setLevel` request handler ([7f600ab]).

## [3.1.0] - 2025-11-28

### Added

- Add OAuth 2.0 support ([ea99fb4]).

### Changed

- Update request forwarding to preserve original client IP addresses
  ([6664353]);
- Create new file on duplicate name when uploading via `upload_file` tool
  ([a1c4c33]);
- Remove permanent deletion capability from `delete_file` tool ([9aa37d7]).
  ([a1c4c33]);
- Clarify the sorting options for the `get_rooms_folder` tool ([0c3daef]);
- Require file extension when uploading via `upload_file` tool ([577ff31]);
- Return users will all statues from the `get_all_people` tool ([081bf37]).

### Fixed

- Include custom configuration headers in CORS headers ([a1bc156]);
- Better validate global configuration ([7df306d]);
- Fix conflict resolution in `copy_batch_items` and `move_batch_items` tools
  ([6bd3734]);
- Format array query parameters using repeated parameter names instead of
  comma-separated values ([c7dc55c]).

## [3.0.1] - 2025-10-28

There are no noticeable changes in version [3.0.1].

## [3.0.0] - 2025-10-28

### Added

- Add partial support for output schemas ([b50a7bc]);
- Add the implementation of SSE transport ([9b3535c], [2504af1], [d63057b]);
- Add the implementation of Streamable HTTP transport ([b1fe294], [2504af1],
  [d63057b]);
- Add the ability to configure using HTTP headers ([785f5dc]);
- Add support for the logging capability ([ce30d96]);
- Add the `DOCSPACE_AUTHORIZATION` option ([6b41eeb]);
- Add the ability to configure using query parameters ([d31464e]).

### Changed

- In the internal Streamable HTTP transport, check `Authorization` and `Referer`
  headers only during the initialization request ([b6e33bf]);
- Update `@modelcontextprotocol/sdk` to 1.17.0 ([8d3f3f3]);
- Ignore the `DOCSPACE_TRANSPORT` option when the `DOCSPACE_INTERNAL` option is
  set ([d643a82]);
- **Breaking** Remove the `DOCSPACE_ORIGIN` option ([ac33ab6]);
- Downgrade the minimum required Node.js version to 18.0.0 ([6ac1d59]).

### Fixed

- Restore access to regular tools when using meta-tools ([eb84c1f]);
- Prevent a disabled tool from being called when a regular tool is called
  ([eb84c1f]);
- In the internal Streamable HTTP transport, allow the `Referer` header to be
  without a trailing slash ([ad70531]);
- Require the `DOCSPACE_HOST` option to be present when the `DOCSPACE_TRANSPORT`
  is set to an HTTP-like transport ([428ee1c]);
- When the `DOCSPACE_TRANSPORT` option is set to `stdio`, validate the
  `DOCSPACE_BASE_URL` only if `DOCSPACE_API_KEY`, `DOCSPACE_AUTH_TOKEN`, or
  `DOCSPACE_USERNAME`/`DOCSPACE_PASSWORD` is present ([428ee1c]);
- Better validate the `DOCSPACE_BASE_URL` option ([428ee1c]);
- The `DOCSPACE_SESSION_TTL` option with the `0` value prevents session
  expiration ([428ee1c]);
- The `DOCSPACE_SESSION_INTERVAL` option with the `0` value disables session
  cleanup ([428ee1c]);
- Make `DOCSPACE_API_KEY`, `DOCSPACE_AUTH_TOKEN`, and
  `DOCSPACE_USERNAME`/`DOCSPACE_PASSWORD` trimmable ([428ee1c]);
- The `DOCSPACE_PORT` option with the `0` value selects a random port
  ([428ee1c]);
- Allow the `65535` value for the `DOCSPACE_PORT` option ([428ee1c]);
- For all options with the boolean type, the empty string value resolves to the
  `false` value ([428ee1c]);
- For all options with the number type, the empty string value resolves to the
  `0` value ([428ee1c]);
- For the `copy_batch_items` and `move_batch_items` tools, change the conflict
  resolution behavior from skipping files to duplicating them ([b2588f3]);
- For the `get_file_info` and `update_file` tools, fix the type of the
  `folderId` field in the response ([2cde131]);
- Fix returning value from the `get_room_security_info` tool ([8dd2099]);
- Fix acceptable fields for the `get_room_security_info` tool ([a5f79c1]);
- For tools that expect datetime fields as objects, change these fields to
  strings ([cbfa539]).

## [2.0.0] - 2025-07-23

### Added

- Add an internal implementation of Streamable HTTP transport ([ca3a432]);
- Add the ability to enable and disable tools ([74ac987]).

### Changed

- Replace `anyOf` with `enum` in JSON schemas ([9d35a14]);
- Gracefully handle SIGTERM and SIGINT signals ([ca3a432]);
- Use native basic authentication ([fcd203a]);
- Update `@modelcontextprotocol/sdk` to 1.16.0 ([2c0f50f]);
- **Breaking** Remove unclaimed tools: `files_get_folders`,
  `files_get_operation_statuses`, `portal_get_quota`, `portal_get_tariff`,
  `settings_get_supported_cultures`, `settings_get_time_zones` ([1eb7792]);
- **Breaking** Rename all tools and reorganize all toolsets ([90c2b72]).

### Fixed

- Remove hardcoded extensions from the `others_download_as_text` tool
  ([0d657d9]).

## [1.3.1] - 2025-07-08

### Changed

- Start the server even if it is misconfigured ([a6b4e85]).

### Fixed

- Verify that at least one of the authentication methods is set ([0ea66c8]).

## [1.3.0] - 2025-07-01

### Added

- Add more filters for tools `get_folder`, `files_get_my_folder`,
  `files_get_room_security_info`, `files_get_rooms_folder`, and `people_get_all`
  ([6d36beb]).

### Changed

- Remove string literals from `RoomType`, `FileShare`, and `FileType` schemas
  ([6d36beb], [97e1454]).

### Fixed

- Fix handling error responses with a non-JSON body ([7e9be5d]).
- Remove invalid filters from tools `get_folder`, `files_get_my_folder`,
  `files_set_room_security`, `files_get_room_security_info`,
  `files_get_rooms_folder`, and `people_get_all_tool` ([6d36beb]).

## [1.2.0] - 2025-06-24

### Added

- Add `fields` filter to `files_get_file_info`, `files_create_folder`,
  `files_get_folder`, `files_get_folder_info`, `files_get_folders`,
  `files_rename_folder`, `files_get_my_folder`, `files_create_room`,
  `files_get_room_info`, `files_update_room`, `files_set_room_security`,
  `files_get_room_security_info`, `files_get_rooms_folder`, and `people_get_all`
  tools ([88f0581]).
- Add general filters to `files_set_room_security` and
  `files_get_room_security_info` tools ([88f0581]).
- Add `DOCSPACE_DYNAMIC` and `DOCSPACE_TOOLSETS` options ([8e2e54a]).

### Changed

- Rename tool `others_get_available_room_invitation_access` to
  `others_get_available_room_access` ([cf92803]).
- Require the `count` filter field be in the range from 1 to 50 ([ae0c83a]).
- Make all filters mandatory ([756fd7b]).

## [1.1.0] - 2025-06-02

### Added

- Add the filters option to the `files_get_rooms_folder` tool ([ecb261e]).
- Add the filters option to the `people_get_all` tool ([97e4d73]).

### Changed

- Change the default `filters.count` value to `30` for the `files_get_folder`
  tool ([036098d]).

## [1.0.0] - 2025-05-13

### Changed

- Clarify that the room invitation access level may vary depending on the room
  type ([52afde9], [ded370e]).
- Clarify the names of the room types in their descriptions ([77aa941]).

## [0.2.0] - 2025-05-07

### Added

- Add the `settings_get_supported_cultures` tool ([c443470], [ea5e530]).
- Add the `settings_get_time_zones` tool ([ce1b5b7], [8ebac70]).
- Add the `portal_get_tariff` tool ([c52624d], [2812396]).
- Add the `portal_get_quota` tool ([91e7cd8], [c0069de]).
- Add the `others_get_available_room_types` tool ([ec8948c]).
- Add the `others_get_available_room_invitation_access` tool ([50ff80a]).

### Changed

- Expand the input for the `files_set_room_security` tool ([0fec2b5],
  [5af63c3]).
- Rephrase descriptions of the inputs of tools ([06934e6]).

### Fixed

- Fix the calculation of the filesize for the `others_upload_file` tool
  ([8a129ad]).
- Add missing input options for the `files_update_room` tool ([7750110]).
- Handle an error response with status 200 when uploading a chunk ([7e0ff48]).

## [0.1.3] - 2025-04-24

### Fixed

- Fix compatibility with Windsurf Editor ([c637742], [3ae9500]).

## [0.1.2] - 2025-04-23

### Fixed

- Fix the hashbang for the bin file ([90745be]).

## [0.1.1] - 2025-04-23

### Fixed

- Fix the path to the bin file ([e3e04c7]).

## [0.1.0] - 2025-04-23

### Added

- The `DOCSPACE_BASE_URL`, `DOCSPACE_ORIGIN`, `DOCSPACE_USER_AGENT`,
  `DOCSPACE_API_KEY`, `DOCSPACE_AUTH_TOKEN`, `DOCSPACE_USERNAME`,
  `DOCSPACE_PASSWORD` configuration options.
- The `files.archive_room`, `files.copy_batch_items`, `files.create_folder`,
  `files.create_room`, `files.delete_file`, `files.delete_folder`,
  `files.get_file_info`, `files.get_folder`, `files.get_folder_info`,
  `files.get_folders`, `files.get_my_folder`, `files.get_operation_statuses`,
  `files.get_room_info`, `files.get_room_security_info`,
  `files.get_rooms_folder`, `files.move_batch_items`, `files.rename_folder`,
  `files.set_room_security`, `files.update_file`, `files.update_room`,
  `others.download_as_text`, `others.upload_file`, `people.get_all` tools.

<!-- Definitions -->

[Keep a Changelog]: https://keepachangelog.com/en/1.1.0/
[Semantic Versioning]: https://semver.org/spec/v2.0.0.html

[RFC 6749]: https://www.rfc-editor.org/rfc/rfc6749.html
[RFC 7636]: https://www.rfc-editor.org/rfc/rfc7636.html
[RFC 8707]: https://www.rfc-editor.org/rfc/rfc8707.html
[RFC 9207]: https://www.rfc-editor.org/rfc/rfc9207.html
[`DOCSPACE_BASE_URL`]: docs/reference/global-configuration.md#docspace_base_url
[`DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY`]: docs/reference/global-configuration.md#docspace_oauth_auth_token_secret_key
[`DOCSPACE_OAUTH_BASE_URL`]: docs/reference/global-configuration.md#docspace_oauth_base_url
[`DOCSPACE_OAUTH_CLIENT_SECRET`]: docs/reference/global-configuration.md#docspace_oauth_client_secret
[`DOCSPACE_SERVER_BASE_URL`]: docs/reference/global-configuration.md#docspace_server_base_url
[`DOCSPACE_TRANSPORT`]: docs/reference/global-configuration.md#docspace_transport

[Unreleased]: https://github.com/onlyoffice/docspace-mcp/compare/v3.6.0...HEAD/
[3.6.0]: https://github.com/onlyoffice/docspace-mcp/compare/v3.5.1...v3.6.0/
[3.5.1]: https://github.com/onlyoffice/docspace-mcp/compare/v3.5.0...v3.5.1/
[3.5.0]: https://github.com/onlyoffice/docspace-mcp/compare/v3.4.1...v3.5.0/
[3.4.1]: https://github.com/onlyoffice/docspace-mcp/compare/v3.4.0...v3.4.1/
[3.4.0]: https://github.com/onlyoffice/docspace-mcp/compare/v3.3.1...v3.4.0/
[3.3.1]: https://github.com/onlyoffice/docspace-mcp/compare/v3.3.0...v3.3.1/
[3.3.0]: https://github.com/onlyoffice/docspace-mcp/compare/v3.2.0...v3.3.0/
[3.2.0]: https://github.com/onlyoffice/docspace-mcp/compare/v3.1.0...v3.2.0/
[3.1.0]: https://github.com/onlyoffice/docspace-mcp/compare/v3.0.1...v3.1.0/
[3.0.1]: https://github.com/onlyoffice/docspace-mcp/compare/v3.0.0...v3.0.1/
[3.0.0]: https://github.com/onlyoffice/docspace-mcp/compare/v2.0.0...v3.0.0/
[2.0.0]: https://github.com/onlyoffice/docspace-mcp/compare/v1.3.1...v2.0.0/
[1.3.1]: https://github.com/onlyoffice/docspace-mcp/compare/v1.3.0...v1.3.1/
[1.3.0]: https://github.com/onlyoffice/docspace-mcp/compare/v1.2.0...v1.3.0/
[1.2.0]: https://github.com/onlyoffice/docspace-mcp/compare/v1.1.0...v1.2.0/
[1.1.0]: https://github.com/onlyoffice/docspace-mcp/compare/v1.0.0...v1.1.0/
[1.0.0]: https://github.com/onlyoffice/docspace-mcp/compare/v0.2.0...v1.0.0/
[0.2.0]: https://github.com/onlyoffice/docspace-mcp/compare/v0.1.3...v0.2.0/
[0.1.3]: https://github.com/onlyoffice/docspace-mcp/compare/v0.1.2...v0.1.3/
[0.1.2]: https://github.com/onlyoffice/docspace-mcp/compare/v0.1.1...v0.1.2/
[0.1.1]: https://github.com/onlyoffice/docspace-mcp/compare/v0.1.0...v0.1.1/
[0.1.0]: https://github.com/onlyoffice/docspace-mcp/releases/tag/v0.1.0/

[c215c2b]: https://github.com/onlyoffice/docspace-mcp/commit/c215c2b411ed4645f6cb434a6cbdfc9339097923/
[fc00c48]: https://github.com/onlyoffice/docspace-mcp/commit/fc00c48a6a4393dee6fd8024c33fe55f662ac6d7/
[be21349]: https://github.com/onlyoffice/docspace-mcp/commit/be21349d1be77d0cd73905372b505f2a4e06b6c6/
[4f32d6e]: https://github.com/onlyoffice/docspace-mcp/commit/4f32d6edc8ce00bdd8d9aeb703582354f4db4161/
[25f8d91]: https://github.com/onlyoffice/docspace-mcp/commit/25f8d913529e8122b3abe412c5ece3f37df542c9/
[f70f4d8]: https://github.com/onlyoffice/docspace-mcp/commit/f70f4d89cd864f3f4262c7cf8ad218c032d0726e/
[03f4a3f]: https://github.com/onlyoffice/docspace-mcp/commit/03f4a3f1ca790326026a2902fa0c5747675eedcb/
[43cf99d]: https://github.com/onlyoffice/docspace-mcp/commit/43cf99da2a63c27c92bf7f8629ae22aab6f82c99/
[8085910]: https://github.com/onlyoffice/docspace-mcp/commit/80859109051094cc98182fdb08919acb16f3f9e2/
[d581403]: https://github.com/onlyoffice/docspace-mcp/commit/d581403960f5d9d4469fe34fb9d5018b86487e19/
[c013032]: https://github.com/onlyoffice/docspace-mcp/commit/c013032f42e9d2b9745c823e8e7615d698533e35/
[6055e36]: https://github.com/onlyoffice/docspace-mcp/commit/6055e3685689ac04ee2c3c4216149490d7c73ec4/
[ef644ae]: https://github.com/onlyoffice/docspace-mcp/commit/ef644aefd8acc5909ce144d22a02a44bdefd85d1/
[839e34f]: https://github.com/onlyoffice/docspace-mcp/commit/839e34f20949d570f407f1743bdf93ab7d4995d8/
[8b58c23]: https://github.com/onlyoffice/docspace-mcp/commit/8b58c236a9888233df7af0e64bc6273aa4ae5602/
[f315fae]: https://github.com/onlyoffice/docspace-mcp/commit/f315fae1910ce0080fa2cb0af584a26e98e8d39c/
[2b5dd29]: https://github.com/onlyoffice/docspace-mcp/commit/2b5dd29699b50c02c810b730b0942f34ae737cea/
[86599bf]: https://github.com/onlyoffice/docspace-mcp/commit/86599bf9a62300430d8e79c3ab864bbfad8bf965/
[65f959a]: https://github.com/onlyoffice/docspace-mcp/commit/65f959af74f410e44d5ce031aceccc2f658ac17e/
[27654dc]: https://github.com/onlyoffice/docspace-mcp/commit/27654dcf0249e8692ab02b56f6dfc45f82672f44/
[ceadba7]: https://github.com/onlyoffice/docspace-mcp/commit/ceadba7dce84f6863c6522c992dbd9b868cbfbd4/
[fa176af]: https://github.com/onlyoffice/docspace-mcp/commit/fa176af3593d6ca6f2a8c0fd64cc9d7047b1155d/
[d85c2f2]: https://github.com/onlyoffice/docspace-mcp/commit/d85c2f2c15ac213493aacacf6ae295b5f22d94f8/
[486b273]: https://github.com/onlyoffice/docspace-mcp/commit/486b2731d0ddf4b6580c393ab5eddd2bb064410a/
[258daa7]: https://github.com/onlyoffice/docspace-mcp/commit/258daa7c9c7f618da7d2a99cf1e860c89015ef88/
[7068e31]: https://github.com/onlyoffice/docspace-mcp/commit/7068e317549db5bb8930450a034bcd4e2a625c1e/
[34e3afb]: https://github.com/onlyoffice/docspace-mcp/commit/34e3afb0701d570f9912faa87a991261409676a2/
[72aafaf]: https://github.com/onlyoffice/docspace-mcp/commit/72aafaf3b11be67a1bd2d85d05c50094420744b0/
[8e27c54]: https://github.com/onlyoffice/docspace-mcp/commit/8e27c549e87349e7ed554f6a0c94b91d73bca51c/
[ca7747f]: https://github.com/onlyoffice/docspace-mcp/commit/ca7747f9475685f4e7660cf5b2286c3f5d0525d9/
[8231c22]: https://github.com/onlyoffice/docspace-mcp/commit/8231c224172321709c7863fd637ae43c1d447b65/
[4846e85]: https://github.com/onlyoffice/docspace-mcp/commit/4846e85e640f9fae143be7b3467e41a5e9fd410c/
[0257f13]: https://github.com/onlyoffice/docspace-mcp/commit/0257f13f9e9202ef4c23129d9f5237f68afe6036/
[2ec43f6]: https://github.com/onlyoffice/docspace-mcp/commit/2ec43f6e2e254b711a12e06c5cda31860e9d0472/
[a38556f]: https://github.com/onlyoffice/docspace-mcp/commit/a38556fef098f03b9edc512fc36f55b7f5576d38/
[352a778]: https://github.com/onlyoffice/docspace-mcp/commit/352a7783b233f0641c37bac59b720aaffa03829b/
[4f7a171]: https://github.com/onlyoffice/docspace-mcp/commit/4f7a1711675bf8f4f4a5f3beaaf2ed428bdf8bfc/
[1603b2d]: https://github.com/onlyoffice/docspace-mcp/commit/1603b2d9b8288a14c1933532d526668096833861/
[09acf2d]: https://github.com/onlyoffice/docspace-mcp/commit/09acf2d1f00f15d6500f1fc96374639eed0bc747/
[ba8ed7f]: https://github.com/onlyoffice/docspace-mcp/commit/ba8ed7f6af6a7df419aa1504d569d12468658985/
[a398d20]: https://github.com/onlyoffice/docspace-mcp/commit/a398d2032dd4f815e223952a11b447a5d2e3e32c/
[8b58db4]: https://github.com/onlyoffice/docspace-mcp/commit/8b58db4c8ac32a16669309ffba4517e83a01969f/
[803c1a4]: https://github.com/onlyoffice/docspace-mcp/commit/803c1a4149f6ac4a935f3c236efbfacbdaded2af/
[f385096]: https://github.com/onlyoffice/docspace-mcp/commit/f3850965931c9e0d6df6b14aa48ef3bc310ede32/
[b4836b9]: https://github.com/onlyoffice/docspace-mcp/commit/b4836b9335a4fa5cd65532c47a3e2931c5f0c584/
[03e75ee]: https://github.com/onlyoffice/docspace-mcp/commit/03e75ee41bb831d3f164979cfd847f858caac999/
[e793918]: https://github.com/onlyoffice/docspace-mcp/commit/e793918192c328ae1b961029650e2c8635323982/
[84df380]: https://github.com/onlyoffice/docspace-mcp/commit/84df3803da0db876ce4d8e5da62ffa1e5f2a45c0/
[fcbdf2f]: https://github.com/onlyoffice/docspace-mcp/commit/fcbdf2f79867df468a362a738265a35837b167ca/
[7e5e282]: https://github.com/onlyoffice/docspace-mcp/commit/7e5e2827986e6f7b224ba8c53715492fd9d59748/
[5e0cf25]: https://github.com/onlyoffice/docspace-mcp/commit/5e0cf25186abb6f2428ca3d75ddd9872296899bb/
[cabffba]: https://github.com/onlyoffice/docspace-mcp/commit/cabffba6ac858db68f87e00828edc018acee5c47/
[f54d135]: https://github.com/onlyoffice/docspace-mcp/commit/f54d1355b6cfa1e42705a7ee344631750e03d150/
[3dbe135]: https://github.com/onlyoffice/docspace-mcp/commit/3dbe1355b347ec374c8a23a3ddc06ca584998e23/
[5daa233]: https://github.com/onlyoffice/docspace-mcp/commit/5daa233e91eed96575829148e3e1de141381dad2/
[6b23e2e]: https://github.com/onlyoffice/docspace-mcp/commit/6b23e2e7d3c3ca0b4c21d43ad88e67c47f17c3d9/
[41ea974]: https://github.com/onlyoffice/docspace-mcp/commit/41ea974dac25f184ac8cd3e7cd79da126f384dac/
[050e932]: https://github.com/onlyoffice/docspace-mcp/commit/050e932c620bfa957781bd964ddde392ecd4d457/
[5edb220]: https://github.com/onlyoffice/docspace-mcp/commit/5edb2208b5d48620d5674f227422e0806536ce5c/
[19d74f0]: https://github.com/onlyoffice/docspace-mcp/commit/19d74f00f521210e01155cf310a35ab9ea6fb6ea/
[932fe9e]: https://github.com/onlyoffice/docspace-mcp/commit/932fe9e55c296c9adbcfb6280279c7a5edf20d90/
[69cd570]: https://github.com/onlyoffice/docspace-mcp/commit/69cd570f555d9e74843a946489852e4b8e46b99d/
[bac7e04]: https://github.com/onlyoffice/docspace-mcp/commit/bac7e04dd1fda09c8db7e23c3c36973511df5ea9/
[35af45a]: https://github.com/onlyoffice/docspace-mcp/commit/35af45aaaf92a6e09e804bfea2831f9149eed164/
[8204500]: https://github.com/onlyoffice/docspace-mcp/commit/8204500712da4785b5764a36e7b670df8832b8bd/
[a1cdc95]: https://github.com/onlyoffice/docspace-mcp/commit/a1cdc957e4b82dcf2f38df38c7ff8e02e6bd1ca5/
[084ab40]: https://github.com/onlyoffice/docspace-mcp/commit/084ab400bdd570002abb4dc6f03d1e33c6601ad9/
[7444a56]: https://github.com/onlyoffice/docspace-mcp/commit/7444a56c8cc5b2d0693ab9f828425d731a71376a/
[07a4fa8]: https://github.com/onlyoffice/docspace-mcp/commit/07a4fa87d0124a904bc7729556a21d637822517b/
[b85f489]: https://github.com/onlyoffice/docspace-mcp/commit/b85f489d4c57751046816c5d43e430a5a2146542/
[2957e91]: https://github.com/onlyoffice/docspace-mcp/commit/2957e91658789c52b04f60eee0de04feeaa9e69d/
[f8f48ee]: https://github.com/onlyoffice/docspace-mcp/commit/f8f48ee08ff4c0a31c7c4856aec5f2db6d1985fa/
[02a41d7]: https://github.com/onlyoffice/docspace-mcp/commit/02a41d7e286fe4760f758c453bbd50d297af47a5/
[cba703e]: https://github.com/onlyoffice/docspace-mcp/commit/cba703e4f0261c5c54d965cde4b601628af7727f/
[b9551bb]: https://github.com/onlyoffice/docspace-mcp/commit/b9551bb7a3c8597178d260c5db2905b21fcce7c3/
[d0d74ce]: https://github.com/onlyoffice/docspace-mcp/commit/d0d74ce1bbf46be2850e6d41b049b7e53583f859/
[cd38376]: https://github.com/onlyoffice/docspace-mcp/commit/cd3837673680c79bea998ec287cceee07729a91f/
[f7be9cc]: https://github.com/onlyoffice/docspace-mcp/commit/f7be9ccc0cb7708948a2d281b9f780e8ebc7f224/
[7f600ab]: https://github.com/onlyoffice/docspace-mcp/commit/7f600abf82016efaa2462bc610155509f12b001e/
[fc3aedb]: https://github.com/onlyoffice/docspace-mcp/commit/fc3aedb08584cc07181bd32480ff7f7add6cd1e3/
[c045998]: https://github.com/onlyoffice/docspace-mcp/commit/fc3aedb08584cc07181bd32480ff7f7add6cd1e3/
[382ebec]: https://github.com/onlyoffice/docspace-mcp/commit/fc3aedb08584cc07181bd32480ff7f7add6cd1e3/
[01bc863]: https://github.com/onlyoffice/docspace-mcp/commit/01bc863b7171c9bec9dd2fd277dbd83e710e7e6c/
[5c52ebe]: https://github.com/onlyoffice/docspace-mcp/commit/5c52ebedf15221a5e9e7c51d1ff9348a89e36b2e/
[b6a3923]: https://github.com/onlyoffice/docspace-mcp/commit/b6a392338b4c9e92f0364dda29212a71c65be2cd/
[38a3a75]: https://github.com/onlyoffice/docspace-mcp/commit/38a3a7587eb8bb4a4c02c136426cf1d59e108c9d/
[a733d43]: https://github.com/onlyoffice/docspace-mcp/commit/a733d43b8881f4825399737bd3ddb172a3b51fac/
[658ffae]: https://github.com/onlyoffice/docspace-mcp/commit/658ffae49f0f8d253346c29f9b0bebb752329f79/
[f03c714]: https://github.com/onlyoffice/docspace-mcp/commit/f03c714cf646bea44bc48bc3dcd3dcc368e90ef6/
[54b90c5]: https://github.com/onlyoffice/docspace-mcp/commit/54b90c565d66dd35b77f738ffee3189759b9bd52/
[3c9432c]: https://github.com/onlyoffice/docspace-mcp/commit/3c9432c16994515dbbc6d6f5f52303c55f868f9a/
[f32f02f]: https://github.com/onlyoffice/docspace-mcp/commit/f32f02fc6e788022954abf114f97bb43e214626c/
[84ab292]: https://github.com/onlyoffice/docspace-mcp/commit/84ab29288f6fad7d9f4fbae862876725d959eb58/
[a8aae98]: https://github.com/onlyoffice/docspace-mcp/commit/a8aae9841413b815d4023ff3e7ca9b47425b230b/
[b8d39d4]: https://github.com/onlyoffice/docspace-mcp/commit/b8d39d4ebfb8824eb5f298aeae63a437219c5801/
[ed5a178]: https://github.com/onlyoffice/docspace-mcp/commit/ed5a1781da629eed4c66b3cddd05a69d6c130bb2/
[02b1525]: https://github.com/onlyoffice/docspace-mcp/commit/02b152547f2ff35b2d17ecb9b8491e97036a0659/
[05d37dd]: https://github.com/onlyoffice/docspace-mcp/commit/05d37ddc35739c496ca307b4b7358558c5db470f/
[1da5a12]: https://github.com/onlyoffice/docspace-mcp/commit/1da5a12c446f1926f63d8b08d302b034e59b7013/
[9abb089]: https://github.com/onlyoffice/docspace-mcp/commit/9abb0898d91ad49aeb450dc41d48b77659a4cd81/
[c7dc55c]: https://github.com/onlyoffice/docspace-mcp/commit/c7dc55cdea38aceb250f08109797e4e9898fc125/
[081bf37]: https://github.com/onlyoffice/docspace-mcp/commit/081bf376dccbfb4b2103b914f4e78687781673ec/
[577ff31]: https://github.com/onlyoffice/docspace-mcp/commit/577ff31bb72def7fe946f70515872ba7b08c8edd/
[0c3daef]: https://github.com/onlyoffice/docspace-mcp/commit/0c3daef35e7d9d55613471b1e3c04e63eff3827d/
[9aa37d7]: https://github.com/onlyoffice/docspace-mcp/commit/9aa37d7b9d53e68c47190edd89bd85d7944dc1a2/
[6bd3734]: https://github.com/onlyoffice/docspace-mcp/commit/6bd37345c76f304b33dc8c753d6444aea5888d7b/
[a1c4c33]: https://github.com/onlyoffice/docspace-mcp/commit/a1c4c335104a4189b8297aea26c92de194b40355/
[6664353]: https://github.com/onlyoffice/docspace-mcp/commit/6664353e85be80d54dd0367bc5b699eb28487edc/
[7df306d]: https://github.com/onlyoffice/docspace-mcp/commit/7df306d675d8f58d36c4836e28023f5e6deaea45/
[a1bc156]: https://github.com/onlyoffice/docspace-mcp/commit/a1bc1567ce16322d5ce2646cc7497d93e82ca70b/
[ea99fb4]: https://github.com/onlyoffice/docspace-mcp/commit/ea99fb443f8ed720bff9ec499ddb94e3e5bd13ae/
[d31464e]: https://github.com/onlyoffice/docspace-mcp/commit/d31464eb9047f49d9aa63b495532a4907e8f81b9/
[6b41eeb]: https://github.com/onlyoffice/docspace-mcp/commit/6b41eebd8b65d3592568880e1966b88bd02a3522/
[cbfa539]: https://github.com/onlyoffice/docspace-mcp/commit/cbfa539d56f4dae66b3888204d1b11ab8a3bcc70/
[a5f79c1]: https://github.com/onlyoffice/docspace-mcp/commit/a5f79c1714fb173a076c61d1bede3d799765a51a/
[8dd2099]: https://github.com/onlyoffice/docspace-mcp/commit/8dd2099cbdd546454a4d2a7087308589f1fe11ff/
[2cde131]: https://github.com/onlyoffice/docspace-mcp/commit/2cde131e7fa0dbb90c90f155f93e86faef0754cb/
[b2588f3]: https://github.com/onlyoffice/docspace-mcp/commit/b2588f37b0e2826c9811e6cec6efbca873e31a87/
[ce30d96]: https://github.com/onlyoffice/docspace-mcp/commit/ce30d9638886433444b8da2d6fc6525bfc0bca5e/
[6ac1d59]: https://github.com/onlyoffice/docspace-mcp/commit/6ac1d59639248efcbbffca1edb82328ba349fddb/
[785f5dc]: https://github.com/onlyoffice/docspace-mcp/commit/785f5dc2dd435150ff7ce4309700d041aa0621a1/
[428ee1c]: https://github.com/onlyoffice/docspace-mcp/commit/428ee1c39f62a0d2d6a93d350187b35c1578e762/
[ac33ab6]: https://github.com/onlyoffice/docspace-mcp/commit/ac33ab651271affc2de6293ea5e12353cd2fa3d8/
[d643a82]: https://github.com/onlyoffice/docspace-mcp/commit/d643a8289b3d3112a15a95c4da477113bcd4f750/
[d63057b]: https://github.com/onlyoffice/docspace-mcp/commit/d63057b57193b7a1d927f56e0da7be1755cb5366/
[ad70531]: https://github.com/onlyoffice/docspace-mcp/commit/ad70531288788dbdea452c71217384325734bcc2/
[2504af1]: https://github.com/onlyoffice/docspace-mcp/commit/2504af1459ce15980dc68366a8a9b3115a71948f/
[9b3535c]: https://github.com/onlyoffice/docspace-mcp/commit/9b3535cba408919d66d36878d218b9e53a8fae4d/
[b1fe294]: https://github.com/onlyoffice/docspace-mcp/commit/b1fe294f86506ab39d987057145142c7e66f76af/
[b6e33bf]: https://github.com/onlyoffice/docspace-mcp/commit/b6e33bfeedb13673374f38f8f846a574813a7876/
[8d3f3f3]: https://github.com/onlyoffice/docspace-mcp/commit/8d3f3f39b3cd99b1fd135881cc1bede193091a6a/
[b50a7bc]: https://github.com/onlyoffice/docspace-mcp/commit/b50a7bc2dc0a4554475e9f8f81a08ad7653870d5/
[eb84c1f]: https://github.com/onlyoffice/docspace-mcp/commit/eb84c1f7ebc16e5af646008b8fffacc51eb4e332/
[90c2b72]: https://github.com/onlyoffice/docspace-mcp/commit/90c2b72b7205173eabc81270f52778f6c6f16d7e/
[1eb7792]: https://github.com/onlyoffice/docspace-mcp/commit/1eb7792071515aba0706f8e0374c836c118b9a3f/
[2c0f50f]: https://github.com/onlyoffice/docspace-mcp/commit/2c0f50f354cda822537759756d7eef35e621d9e8/
[fcd203a]: https://github.com/onlyoffice/docspace-mcp/commit/fcd203ada86b2cd1a43ab7ad04602c60bd00b881/
[0d657d9]: https://github.com/onlyoffice/docspace-mcp/commit/0d657d9d35c819aeddf80ec58f8f6a18081b5f23/
[74ac987]: https://github.com/onlyoffice/docspace-mcp/commit/74ac987ea8e790058f3ca5dcf2da4087ba5671a3/
[ca3a432]: https://github.com/onlyoffice/docspace-mcp/commit/ca3a432764932abb7e5ff8e40667bff3a94b907f/
[9d35a14]: https://github.com/onlyoffice/docspace-mcp/commit/9d35a14cfd08181141b4c769f1ebaddd4754022d/
[a6b4e85]: https://github.com/onlyoffice/docspace-mcp/commit/a6b4e852d39d9247fd71843dc0fe7d374d78dde3/
[0ea66c8]: https://github.com/onlyoffice/docspace-mcp/commit/0ea66c84ddb9ee6899b093e64881a201d4601a4b/
[97e1454]: https://github.com/onlyoffice/docspace-mcp/commit/97e1454d28425b5549e4e0c7562d19e2136919c7/
[7e9be5d]: https://github.com/onlyoffice/docspace-mcp/commit/7e9be5dd0fc59c9dca2964a9588db914d020472c/
[6d36beb]: https://github.com/onlyoffice/docspace-mcp/commit/6d36beb94176e45acba35bd660e37294fc0fe22a/
[756fd7b]: https://github.com/onlyoffice/docspace-mcp/commit/756fd7bb8b97f6d0721b369fbcd265efe1a3686c/
[8e2e54a]: https://github.com/onlyoffice/docspace-mcp/commit/8e2e54a3f67647ea844047e90be189714baf677d/
[ae0c83a]: https://github.com/onlyoffice/docspace-mcp/commit/ae0c83aa87de4db1cf539547b866d656831eae94/
[88f0581]: https://github.com/onlyoffice/docspace-mcp/commit/88f058197e951b5451fb33378c5afed8164ff696/
[cf92803]: https://github.com/onlyoffice/docspace-mcp/commit/cf92803be37618cfef7bd1a313411ce775ea3cea/
[036098d]: https://github.com/onlyoffice/docspace-mcp/commit/036098db62ab4c4b29ab5e0b40c34ef1ced4efaa/
[97e4d73]: https://github.com/onlyoffice/docspace-mcp/commit/97e4d73bf6a740939e7b2223414ef82c45d4f8f0/
[ecb261e]: https://github.com/onlyoffice/docspace-mcp/commit/ecb261e0072f80bd6f989b813cc5f2823ac16c5d/
[77aa941]: https://github.com/onlyoffice/docspace-mcp/commit/77aa941cf0240d547d5c18a06dc26e26418313aa/
[ded370e]: https://github.com/onlyoffice/docspace-mcp/commit/ded370eb903008e6b8311d1e08604abe6ced464f/
[52afde9]: https://github.com/onlyoffice/docspace-mcp/commit/52afde93fdb637cd6b08af8564358ad95b25f99f/
[7e0ff48]: https://github.com/onlyoffice/docspace-mcp/commit/7e0ff480719118b0954e4cfcfc1a90d063f428c9/
[50ff80a]: https://github.com/onlyoffice/docspace-mcp/commit/50ff80a8ce87e4a838c6cb747fa927a284568242/
[ec8948c]: https://github.com/onlyoffice/docspace-mcp/commit/ec8948c271eb26eae2e953b886918afeb034215a/
[06934e6]: https://github.com/onlyoffice/docspace-mcp/commit/06934e6ae61256a619c8d01803047c019dac4048/
[7750110]: https://github.com/onlyoffice/docspace-mcp/commit/7750110bcbaa4590ede47f9fe3cc20a746046625/
[5af63c3]: https://github.com/onlyoffice/docspace-mcp/commit/5af63c36dc3f548bcf877171485574d53db0eb6b/
[0fec2b5]: https://github.com/onlyoffice/docspace-mcp/commit/0fec2b53dbb143b801193ac7965253ac91f7d259/
[c0069de]: https://github.com/onlyoffice/docspace-mcp/commit/c0069de16aaab2b0bde2653164563a312d38abb7/
[91e7cd8]: https://github.com/onlyoffice/docspace-mcp/commit/91e7cd84802a15ab53a93e8f611ba8ebbe5b7314/
[2812396]: https://github.com/onlyoffice/docspace-mcp/commit/28123964a9385498f06dd71438cbeab50a285f15/
[c52624d]: https://github.com/onlyoffice/docspace-mcp/commit/c52624d6c125174d27104978bcfbff73e43056f7/
[8ebac70]: https://github.com/onlyoffice/docspace-mcp/commit/8ebac7025ac1de75f1edd78b0c777688105301f6/
[ce1b5b7]: https://github.com/onlyoffice/docspace-mcp/commit/ce1b5b75fe082e4abaf3a74f232ee35463891db0/
[ea5e530]: https://github.com/onlyoffice/docspace-mcp/commit/ea5e5305abc8ca083420fea2014d8f85b0c361ec/
[c443470]: https://github.com/onlyoffice/docspace-mcp/commit/c44347084d3e51e6fd6e174af580085768539f9b/
[8a129ad]: https://github.com/onlyoffice/docspace-mcp/commit/8a129ad28ddd588123af044f74c51f8a7043eb0d/
[3ae9500]: https://github.com/onlyoffice/docspace-mcp/commit/3ae95005e7c0b1a5f40e0401cd6d41ab6939b675/
[c637742]: https://github.com/onlyoffice/docspace-mcp/commit/c63774232644f9479d54768b527f81390959b513/
[90745be]: https://github.com/onlyoffice/docspace-mcp/commit/90745beb9a5827bd8a7a57fc72fe84468403e26b/
[e3e04c7]: https://github.com/onlyoffice/docspace-mcp/commit/e3e04c7435b753a0bfa0b56f3c2b00ffa77e13d3/
