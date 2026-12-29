/**
 * @module
 * @mergeModuleWith oauth
 */

import crypto from "node:crypto"
import {isLoopback} from "./resource.ts"

export type ConsentPageOptions = {
  action: string
  clientId: string
  redirectUri: string
  state: string
  codeChallenge: string
  csrf: string
  retry?: boolean
}

export type RefusalPageOptions = {
  denied: boolean
  reason?: string
  redirectUri?: string
  returnUrl?: string
}

export function isLocalRedirectUri(u: URL): boolean {
  // Other schemes are not treated as local because some of them open websites,
  // for example microsoft-edge:https://example.com.
  return isWeb(u) && isLoopback(u.hostname)
}

function isWeb(u: URL): boolean {
  return u.protocol === "http:" || u.protocol === "https:"
}

function addressTile(u: URL): string {
  let name = u.host
  let uri = `<p class="uri">${escapeHtml(u.href)}</p>\n`
  if (!isWeb(u)) {
    // Some schemes open websites, so the scheme alone would hide the real address.
    name = u.href
    uri = ""
  }

  let icon = siteIcon
  let note = ""
  if (isLocalRedirectUri(u)) {
    icon = appIcon
    note = "<p>An application on this computer</p>\n"
  }

  return `<section class="tile">
${icon}
<div>
<p class="name">${escapeHtml(name)}</p>
${note}${uri}</div>
</section>`
}

export function consentPage(o: ConsentPageOptions): string {
  const u = new URL(o.redirectUri)

  let warning = "Continue only if you started this connection yourself and trust this address."
  if (isLocalRedirectUri(u)) {
    warning = "Continue only if you have just started connecting from an application on this computer."
  }

  let retry = ""
  if (o.retry) {
    retry = "<p>This page was out of date, so your choice was not applied. Please choose again.</p>\n"
  }

  return page("Allow access to ONLYOFFICE Apps", `<h1>An application would like to access <strong>your ONLYOFFICE Apps account</strong> through the MCP server</h1>
${addressTile(u)}
<div class="text">
${retry}<p>The application will act on your behalf with all the permissions of this connection, including access to your files and rooms.</p>
<p><strong>${warning}</strong></p>
</div>
<form method="post" action="${escapeHtml(o.action)}">
<input type="hidden" name="client_id" value="${escapeHtml(o.clientId)}">
<input type="hidden" name="redirect_uri" value="${escapeHtml(o.redirectUri)}">
<input type="hidden" name="state" value="${escapeHtml(o.state)}">
<input type="hidden" name="code_challenge" value="${escapeHtml(o.codeChallenge)}">
<input type="hidden" name="csrf" value="${escapeHtml(o.csrf)}">
<button class="primary" name="decision" value="allow">Allow</button>
<button name="decision" value="deny">Deny</button>
</form>
<p>Next, you may be asked to sign in to ONLYOFFICE Apps and confirm access there.</p>`)
}

export function refusalPage(o: RefusalPageOptions): string {
  let title = "Sign-in failed"
  if (o.denied) {
    title = "Access denied"
  }

  let reason = ""
  if (o.reason) {
    reason = `\n<p>Reason: ${escapeHtml(o.reason)}</p>`
  }

  let back = ""
  if (o.redirectUri && o.returnUrl) {
    back = `
${addressTile(new URL(o.redirectUri))}
<div class="text">
<p><a href="${escapeHtml(o.returnUrl)}">Return to the application</a> only if you trust this address.</p>
</div>`
  }

  return page(title, `<h1><strong>${title}</strong></h1>
<div class="text">
<p>The application did not get access to your ONLYOFFICE Apps account. You can close this page.</p>${reason}
</div>${back}`)
}

function page(title: string, content: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>${css}</style>
</head>
<body>
${background}
<main>
${logo}
<div class="card">
${content}
</div>
</main>
</body>
</html>
`
}

function escapeHtml(s: string): string {
  return s.replaceAll(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`)
}

const css = `
:root{--bg:#fff;--shadow:0 5px 20px rgba(4,15,27,.08);--text:#333;--muted:#657077;--line:#d0d5da;--tile:#f3f4f4;--active:#eceef1;--hover:#5299e0;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#333;--shadow:0 5px 20px rgba(4,15,27,.16);--text:#fff;--muted:#adadad;--line:#474747;--tile:#3d3d3d;--active:#282828;--hover:#858585;color-scheme:dark}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:56px 16px;background:var(--bg);color:var(--text);font:13px/20px "Open Sans",-apple-system,"Segoe UI",sans-serif}
.waves{position:fixed;inset:0;width:100%;height:100%;z-index:-1}
main{width:384px}
.logo{display:block;height:44px;margin:0 auto 40px}
.card{padding:32px;border-radius:12px;background:var(--bg);box-shadow:var(--shadow)}
h1{margin:0;font-size:16px;line-height:22px;font-weight:400;text-align:center}
p{margin:0}
.tile{display:flex;align-items:center;gap:12px;margin-top:24px;padding:12px 16px;border-radius:3px;background:var(--tile)}
.tile div{min-width:0;flex:1}
.icon{width:32px;height:32px;flex:none;color:var(--muted)}
.name{font-size:16px;line-height:22px;font-weight:600;overflow-wrap:anywhere}
.uri{color:var(--muted);font-size:12px;line-height:16px;overflow-wrap:anywhere}
.text{margin-top:24px}
.text p+p{margin-top:12px}
a{color:inherit}
form{display:flex;gap:8px;margin:32px 0 16px}
button{flex:1;height:40px;padding:0 28px;border:1px solid var(--line);border-radius:3px;background:var(--bg);color:var(--text);font:600 14px/16px "Open Sans",-apple-system,"Segoe UI",sans-serif;cursor:pointer}
button:hover{border-color:var(--hover)}
button:active{background:var(--active)}
button.primary{border-color:#5299e0;background:#5299e0;color:#fff}
button.primary:hover{opacity:.85}
button:focus-visible{outline:2px solid #5299e0;outline-offset:2px}
@media (max-width:600px){body{align-items:start;padding:24px 16px}main{width:100%}.logo{height:32px;margin-bottom:32px}.waves{display:none}.card{padding:0;border-radius:0;box-shadow:none;background:none}}
`

// There is no form-action directive because Chrome also applies it to the
// redirect that follows the form submission, which would block the sign-in.
export const consentPageHeaders: Record<string, string> = {
  "Cache-Control": "no-store",
  "Content-Security-Policy": [
    "default-src 'none'",
    `style-src 'sha256-${crypto.createHash("sha256").update(css).digest("base64")}'`,
    "base-uri 'none'",
    "frame-ancestors 'none'",
  ].join("; "),
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
}

const siteIcon = '<svg class="icon" viewBox="0 0 32 32" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><circle cx="16" cy="16" r="11"/><ellipse cx="16" cy="16" rx="5" ry="11"/><path d="M5.6 12.5h20.8M5.6 19.5h20.8"/></svg>'

const appIcon = '<svg class="icon" viewBox="0 0 32 32" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><rect x="5" y="6.5" width="22" height="15" rx="2"/><path d="M16 21.5v4.5M11 26h10"/></svg>'

// The logo and the background come from the sign-in page of ONLYOFFICE Apps:
// public/images/logo/loginpage.svg and public/images/background.pattern.react.svg.
const logo = '<svg class="logo" role="img" aria-label="ONLYOFFICE" viewBox="0 0 473.18 88" fill="none"><g><path fill-rule="evenodd" clip-rule="evenodd" d="M41.7502 86.9215L2.50719 68.8045C-0.835731 67.2228 -0.835731 64.7785 2.50719 63.3406L16.1696 57.014L41.6049 68.8045C44.9478 70.3861 50.3255 70.3861 53.5231 68.8045L78.9584 57.014L92.6208 63.3406C95.9637 64.9222 95.9637 67.3666 92.6208 68.8045L53.3778 86.9215C50.3255 88.3593 44.9478 88.3593 41.7502 86.9215Z" fill="#FF6F3D"/><path fill-rule="evenodd" clip-rule="evenodd" d="M41.623 64.5024L2.49955 46.3644C-0.833185 44.7809 -0.833185 42.3337 2.49955 40.8942L15.8305 34.7042L41.623 46.6523C44.9557 48.2358 50.3171 48.2358 53.505 46.6523L79.2975 34.7042L92.6284 40.8942C95.9611 42.4776 95.9611 44.9248 92.6284 46.3644L53.505 64.5024C50.1722 66.0859 44.8108 66.0859 41.623 64.5024Z" fill="#95C038"/><path fill-rule="evenodd" clip-rule="evenodd" d="M41.623 42.3161L2.49955 24.4391C-0.833185 22.8784 -0.833185 20.4664 2.49955 19.0476L41.623 1.17052C44.9557 -0.390174 50.3171 -0.390174 53.505 1.17052L92.6284 19.0476C95.9611 20.6083 95.9611 23.0203 92.6284 24.4391L53.505 42.3161C50.1722 43.7349 44.8108 43.7349 41.623 42.3161Z" fill="#5DC0E8"/></g><path fill-rule="evenodd" clip-rule="evenodd" d="M117.331 43.6777C117.331 27.8388 128.129 21.3536 139.117 21.3536C150.106 21.3536 160.904 27.8388 160.904 43.6777C160.904 59.5166 150.106 66.0019 139.117 66.0019C128.129 66.0019 117.331 59.5166 117.331 43.6777ZM151.377 43.6777C151.377 28.8989 142.484 27.5894 139.117 27.5894C135.751 27.5894 126.858 28.8989 126.858 43.6777C126.858 58.4566 135.751 59.7661 139.117 59.7661C142.484 59.7661 151.377 58.4566 151.377 43.6777ZM177.252 65.503H168.232V21.8524H179.92L195.291 49.3523L197.642 55.2763H197.832L197.642 47.5439V21.8524H206.661V65.503H194.974L179.475 36.9431L177.252 32.0791H177.061L177.252 39.8115V65.503ZM215.561 65.503H242.239V58.1448H224.581V21.8524H215.561V65.503ZM251.005 47.6686L234.617 21.8524H245.034L254.181 37.1925L255.578 40.1857H255.769L257.293 37.1925L266.503 21.8524H276.031L260.024 47.7933V65.503H251.005V47.6686ZM297.046 21.3536C286.057 21.3536 275.259 27.8388 275.259 43.6777C275.259 59.5166 286.057 66.0019 297.046 66.0019C308.035 66.0019 318.833 59.5166 318.833 43.6777C318.833 27.8388 308.035 21.3536 297.046 21.3536ZM297.046 27.5894C300.412 27.5894 309.305 28.8989 309.305 43.6777C309.305 58.4566 300.412 59.7661 297.046 59.7661C293.679 59.7661 284.787 58.4566 284.787 43.6777C284.787 28.8989 293.679 27.5894 297.046 27.5894ZM335.18 65.503H326.161V21.8524H351.06V29.2107H335.18V39.8115H350.298V46.9827H335.18V65.503ZM357.424 65.503H366.443V46.9827H381.561V39.8115H366.443V29.2107H382.323V21.8524H357.424V65.503ZM397.707 65.503H388.687V21.8524H397.707V65.503ZM439.072 56.7105C436.849 57.7083 433.736 58.6436 429.798 58.6436C421.795 58.6436 414.553 54.3409 414.553 43.8024C414.553 34.8853 420.461 28.7118 430.433 28.7118C433.8 28.7118 436.658 29.3354 439.262 30.3331L439.643 22.8502C436.277 21.7901 433.292 21.3536 429.798 21.3536C415.824 21.3536 405.026 28.8989 405.026 43.9272C405.026 59.8284 417.094 66.0019 428.146 66.0019C431.704 66.0019 435.705 65.4406 439.643 64.1311L439.072 56.7105ZM473.174 65.503H446.623V21.8524H473.174V29.5848H455.643V39.4374H471.586V46.6085H455.643V57.7706H473.174V65.503Z" fill="currentColor"/></svg>'

const background = '<svg class="waves" preserveAspectRatio="xMinYMin slice" aria-hidden="true" viewBox="0 0 1440 1024" fill="none"><path opacity="0.2" fill-rule="evenodd" clip-rule="evenodd" d="M64.6252 690.409L-919.12 986.977C-1004.49 1013.18 -1013.6 1072.53 -939.494 1119.65L-74.1381 1702.89C14.1367 1767.84 98.0781 1792.04 227.343 1745.01L1209.66 1449.78C1295.03 1423.58 1304.14 1364.23 1230.04 1317.1L403.802 732.879C315.028 664.677 226.063 647.445 64.6252 690.409Z" fill="#BDECFF"/><path opacity="0.25" fill-rule="evenodd" clip-rule="evenodd" d="M1209.36 391.601L2228.17 575.781C2315.2 592.373 2330.62 649.928 2262.64 704.433L1472.4 1373.42C1405.32 1431.31 1281.37 1464.53 1197.69 1447.04L178.873 1262.86C91.8429 1246.27 76.4234 1188.71 144.406 1134.21L934.65 465.22C1012.63 397.338 1126.59 377.497 1209.36 391.601Z" fill="#BDECFF"/><path opacity="0.3" fill-rule="evenodd" clip-rule="evenodd" d="M967.484 836.396L881.673 1868.31C875.172 1956.68 926.767 1986.47 997.002 1934.91L1847.63 1344.62C1920.9 1294.81 1985.06 1183.66 1989.83 1098.29L2075.64 66.374C2082.14 -21.9972 2030.55 -51.7898 1960.31 -0.221198L1109.68 590.062C1023.94 647.831 975.285 752.781 967.484 836.396Z" fill="#BDECFF"/></svg>'
