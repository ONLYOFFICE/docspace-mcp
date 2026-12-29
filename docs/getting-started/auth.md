# Authentication with the ONLYOFFICE Apps MCP Server

The ONLYOFFICE Apps MCP server acts as an OAuth proxy between MCP clients and the ONLYOFFICE Apps authorization server, handling compatibility gaps in dynamic client registration and scope handling automatically.

## Dynamic client registration

The ONLYOFFICE Apps authorization server does not support OAuth dynamic client registration, which the MCP authorization specification relies on. Without this support, MCP clients cannot register themselves directly with the ONLYOFFICE Apps authorization server.

The MCP server addresses this limitation by operating in one of two modes:

1. When configured with pre-defined OAuth credentials, the MCP server exposes a
   registration endpoint. All MCP clients share the same OAuth application, but
   each registration gets its own client ID, which the MCP server replaces with
   the pre-defined one in requests to ONLYOFFICE Apps;
2. When configured without pre-defined OAuth credentials, the MCP server expects
   users to provide their own OAuth client credentials through the MCP client
   interface.

The first mode is optional. The second mode is always available when OAuth
is enabled.

## Scope handling

The MCP server modifies the OAuth flow to address scope-related compatibility
issues between MCP clients and the ONLYOFFICE Apps authorization server:

1. Some MCP clients request scopes that the ONLYOFFICE Apps authorization server does
   not recognize, causing the authorization server to reject the request. The
   MCP server ignores all scope parameters from incoming requests and omits them
   when forwarding to the authorization server. The ONLYOFFICE Apps authorization
   server interprets requests without scope parameters as requesting all scopes
   granted to the application;
2. Some MCP clients validate scope values in token responses. When the ONLYOFFICE Apps
   authorization server returns all scopes granted to the application, these
   clients may fail or display errors if the returned scopes differ from those
   they requested. The MCP server removes scope values from token responses
   before returning them to MCP clients.

Users effectively operate with all permissions granted to the OAuth application,
regardless of which scopes the MCP client originally requested.

## How the MCP server addresses the ONLYOFFICE Apps authorization limitations

The MCP server acts as an OAuth proxy to address these limitations by using the ONLYOFFICE Apps API to create an OAuth application and then using the client details to authenticate the MCP server-client connection.

To create an ONLYOFFICE Apps OAuth application, follow the steps in the [ONLYOFFICE Apps
OAuth application creation guide](https://api.onlyoffice.com/docspace/api-backend/get-started/authentication/oauth2/creating-oauth-app/).
When configuring the application, ensure the following settings are properly
configured:

- **Redirect URIs**: Set to the MCP server's callback endpoint. For the public
  instance, use https://mcp.onlyoffice.com/oauth/callback. For self-hosted
  instances, replace the base URL with your MCP server's URL;
- **Allowed Origins**: Set to the MCP server's base URL. For the public
  instance, use https://mcp.onlyoffice.com. For self-hosted instances, use your
  MCP server's URL;
- **PKCE**: Enable PKCE (Proof Key for Code Exchange) for the application.

After creating the application, note the **Client ID** and **Client Secret**
values. Use these credentials to configure the MCP server or [provide them
through the MCP client interface.](clients.md)

## Consent page

All MCP clients connect through the same ONLYOFFICE Apps OAuth application, so
ONLYOFFICE Apps cannot tell them apart. For this reason, the MCP server shows its
own consent page before the ONLYOFFICE Apps sign-in. The page displays the
address that will receive access. Select **Allow** only if you started the
connection yourself and trust the address.

The page appears each time a client connects, but not when it refreshes its
token. Sign-in has to be completed in the browser where access was allowed, with
cookies enabled.

If you deny access here or in ONLYOFFICE Apps, a registered client with a
loopback address, such as `http://127.0.0.1`, is notified automatically. For
other registered clients, including desktop applications with their own URL
scheme such as `cursor://`, the page offers a link back to the application,
because anyone can register an address. Clients whose redirect URIs are not
checked are not notified.

Registered clients are notified in the same way when the MCP server rejects their
authorization request, for example because of a wrong `resource` or missing PKCE.

## Redirect URIs

The client ID issued at registration contains the encrypted redirect URIs of the
client. The MCP server accepts only these addresses at sign-in. They must match
exactly, except for the port of loopback addresses such as `http://127.0.0.1`.
Changing the encryption key or the address of the MCP server invalidates the
issued client IDs, so clients have to register again.

Clients must always send `redirect_uri` in the authorization request, even if
they registered only one address.

The redirect URIs are not checked in two cases, where only the consent page
protects the user:

- The client uses its own ONLYOFFICE Apps OAuth application, whose client
  addresses are unknown to the MCP server;
- The request uses the shared client ID, which clients received before this check
  was added. This ID is not secret, so anyone can use it with any address. The
  MCP server logs a warning about such requests. A future version will reject
  them.

## Refresh tokens issued before version 3.6.0

Since version 3.6.0, the MCP server encrypts refresh tokens and binds them to the
client. Refresh tokens issued by earlier versions are still accepted from any
client and replaced with encrypted ones at the first refresh. The MCP server logs
a warning about each such replacement.

This is temporary. A future version, released at least 60 days after 3.6.0, will
reject these tokens, and clients that still use them will have to sign in again.
By default, ONLYOFFICE Apps refresh tokens expire after 60 days. To avoid
repeated sign-ins, run 3.6.0 or later for at least 60 days before upgrading to
that version.

## PKCE

MCP clients that connect without a client secret must use PKCE with the `S256`
method. Clients that send a client secret may omit it. If they do send a
`code_challenge`, its method must also be `S256`.

## Other authentication methods

Aside from authenticating with OAuth, the ONLYOFFICE Apps MCP server also allows you to authenticate with:

- API Key (Header)
- Personal Access Token (PAT)
- API key in Authorization header

## Resolving authentication

The authentication resolution process depends on the transport type used and the authentication methods configured. For detailed flowcharts of each scenario, see [Authentication resolution](../reference/authentication-resolution.md).
