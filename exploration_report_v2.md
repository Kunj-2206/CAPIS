# Exploration Report — ENG-HTB-DARKNESS

- **Outcome:** exploration_done — all permitted phases drained (model surfaced no new reachable action); 27 opportunity(ies) left unpursued
- **Turns:** 35 · **Final phase:** done
- **Coverage (diagnostic):** 80% — _DIAGNOSTIC ONLY — an estimate of the surface explored, not a guarantee that the target is fully assessed._

## Discovered state
- Hosts: 2
- Services: 3
- Identities: 0
- Credentials: 0
- Accesses: 0
- Findings: 91

## Budget
- Actions: 27 / 200
- Exploit actions: 10 / 30
- Time: 20.43 / 180 min

## Findings

| Subject | Class | Severity | Detail |
|---|---|---|---|
| service:10.129.229.66:80/tcp | service_fingerprint | info | service=nginx; http-title=Hack The Box :: Penetration Testing Labs |
| service:10.129.229.66:80/tcp | nmap_http_headers | info | http-headers: Server: nginx |
| service:10.129.229.66:80/tcp | nmap_http_headers | info | http-headers: Date: Fri, 18 Dec 2026 21:57:49 GMT |
| service:10.129.229.66:80/tcp | nmap_http_headers | info | http-headers: Content-Type: text/html; charset=UTF-8 |
| service:10.129.229.66:80/tcp | nmap_http_headers | info | http-headers: Transfer-Encoding: chunked |
| service:10.129.229.66:80/tcp | nmap_http_headers | info | http-headers: Connection: close |
| service:10.129.229.66:80/tcp | nmap_http_headers | info | http-headers: Set-Cookie: PHPSESSID=aqgquejodo4lq883gf2dcrrg8t; path=/ |
| service:10.129.229.66:80/tcp | nmap_http_headers | info | http-headers: Expires: Thu, 19 Nov 1981 08:52:00 GMT |
| service:10.129.229.66:80/tcp | nmap_http_headers | info | http-headers: Cache-Control: no-store, no-cache, must-revalidate |
| service:10.129.229.66:80/tcp | nmap_http_headers | info | http-headers: Pragma: no-cache |
| service:10.129.229.66:80/tcp | nmap_http_headers | info | http-headers: (Request type: GET) |
| service:10.129.229.66:80/tcp | nmap_http_title | info | http-title: Hack The Box :: Penetration Testing Labs |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.229.66:80/logout (Status 302, Size 0) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.229.66:80/register (Status 200, Size 4527) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.229.66:80/login (Status 200, Size 3704) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.229.66:80/api (Status 401, Size 0) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.229.66:80/home (Status 302, Size 0) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.229.66:80/404 (Status 200, Size 1674) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.229.66:80/invite (Status 200, Size 3859) |
| service:2million.htb:80/tcp | web_content | info | [html 200] title: Hack The Box :: Penetration Testing Labs || comments: Core CSS | Wrapper | Main content | End main content | End wrapper || interesting: <label class="control-label" for="code">Invite Code</label> | <input type="text" title="Please enter your invite code" required="" value="" name="code" id="code" class="form-control"> | <span class="help-block small text-center">If you are already a member click  <a href="/login">here</a> to login.</span> | url: '/api/v1/invite/verify', | if (response[0] === 200 && response.success === 1 && response.data.message === "Invite code is valid!") { | // Store the invite code in localStorage | window.location.href = '/register'; | alert("Invalid invite code. Please try again."); || body: <!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="utf-8">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="An online platform to test and advance your skills in penetration testing and cyber security. Join today and start training in our online labs." />
    <meta name="keywords" content="penetration testing, pen testing, penetration testing labs, pen testing labs, penetration testing training">
    <meta name="author" content="Hack The Box">

    <title>Hack The Box :: Penetration Testing Labs</title>
    <link rel="canonical" href="https://www.hackthebox.eu" />
    <link rel="icon" href="/images/favicon.png">
    <!-- Core CSS -->
    <link href="/css/htb-frontend.css" rel="stylesheet">
</head>
<body class="blank" style="overflow-y:hidden; ">
    <!-- Wrapper-->
    <div class="wrapper">
    
            <!-- Main content-->
            <section class="content" style="margin:0px; padding:0px;">
                <div class="container-center centerbox">


            <div class="view-header">
                <div class="header-icon">
                    <i class="pe page-header-icon pe-7s-smile"></i>
          |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /api/v1/invite/verify |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /body |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /button |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /div |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /form |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /h3 |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /head |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /html |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /js/htb-frontend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /js/inviteapi.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /label |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /login |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /register |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /script |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /section |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /small |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /span |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: /title |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/invite: https://www.hackthebox.eu |
| service:2million.htb:80/tcp | web_content | info | [javascript 200] interesting: eval(function(p,a,c,k,e,d){e=function(c){return c.toString(36)};if(!''.replace(/^/,String)){while(c--){d[c.toString(a)]=k[c]||c.toString(a)}k=[function(e){return d[e]}];e=function(){return'\\w+'};c=1} || body: eval(function(p,a,c,k,e,d){e=function(c){return c.toString(36)};if(!''.replace(/^/,String)){while(c--){d[c.toString(a)]=k[c]||c.toString(a)}k=[function(e){return d[e]}];e=function(){return'\\w+'};c=1};while(c--){if(k[c]){p=p.replace(new RegExp('\\b'+e(c)+'\\b','g'),k[c])}}return p}('1 i(4){h 8={"4":4};$.9({a:"7",5:"6",g:8,b:\'/d/e/n\',c:1(0){3.2(0)},f:1(0){3.2(0)}})}1 j(){$.9({a:"7",5:"6",b:\'/d/e/k/l/m\',c:1(0){3.2(0)},f:1(0){3.2(0)}})}',24,24,'response|function|log|console|code|dataType|json|POST|formData|ajax|type|url|success|api/v1|invite|error|data|var|verifyInviteCode|makeInviteCode|how|to|generate|verify'.split('|'),0,{})) |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/js/inviteapi.min.js: /d/e/k/l/m |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/js/inviteapi.min.js: /d/e/n |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/js/inviteapi.min.js: /v1 |
| service:2million.htb:80/tcp | web_content | info | [html 200] title: Hack The Box :: Penetration Testing Labs || comments: Core CSS | Wrapper | Main content | End main content | End wrapper || interesting: <form id="registerForm" role="form" method="POST" action="/api/v1/user/register"> | <label class="control-label" for="name">Invite code</label> | <input readonly type="text" title="Invite code" required="" value="" name="code" id="code" class="form-control"> | <label class="control-label" for="password">Password</label> | <input type="password" title="Password should contain capital, small, numbers and special chars." placeholder="" required="" name="password" id="password" class="form-control"> | <label class="control-label" for="password_confirmation">Confirm password</label> | <input type="password" title="Type the same password again." placeholder="" required="" name="password_confirmation" id="password_confirmation" class="form-control"> | <button class="btn btn-accent pull-right">Register</button> || body: <!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="utf-8">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="An online platform to test and advance your skills in penetration testing and cyber security. Join today and start training in our online labs." />
    <meta name="keywords" content="penetration testing, pen testing, penetration testing labs, pen testing labs, penetration testing training">
    <meta name="author" content="Hack The Box">

    <title>Hack The Box :: Penetration Testing Labs</title>
    <link rel="canonical" href="https://www.hackthebox.eu" />
    <link rel="icon" href="/images/favicon.png">
    <!-- Core CSS -->
    <link href="/css/htb-frontend.css" rel="stylesheet">
</head>
<body class="blank" style="overflow-y:hidden; ">
    <!-- Wrapper-->
    <div class="wrapper">
            <!-- Main content-->
            <section class="content" style="margin:0px;  |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /api/v1/user/register |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /body |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /button |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /div |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /form |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /h3 |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /head |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /html |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /js/htb-frontend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /js/inviteapi.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /label |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /script |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /section |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /small |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: /title |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/register: https://www.hackthebox.eu |
| service:2million.htb:80/tcp | web_content | info | [html 405]  |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.229.66:80/api/v1/invite/how/to/generate -> 200 | type application/json || body: {"0":200,"success":1,"data":{"data":"Va beqre gb trarengr gur vaivgr pbqr, znxr n CBFG erdhrfg gb \/ncv\/i1\/vaivgr\/trarengr","enctype":"ROT13"},"hint":"Data is encrypted ... We should probbably check the encryption type in order to decrypt it..."} |
| service:2million.htb:80/tcp | session_state | info | session cookies: ['PHPSESSID']; set this call: ['PHPSESSID'] |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in POST http://10.129.229.66:80/api/v1/invite/how/to/generate response: /ncv |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in POST http://10.129.229.66:80/api/v1/invite/how/to/generate response: /i1 |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in POST http://10.129.229.66:80/api/v1/invite/how/to/generate response: /vaivgr |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in POST http://10.129.229.66:80/api/v1/invite/how/to/generate response: /trarengr |
| service:2million.htb:80/tcp | wapiti_content_security_policy_configuration | low | Content Security Policy Configuration: CSP is not set for URL: http://10.129.229.66/ at / |
| service:2million.htb:80/tcp | wapiti_clickjacking_protection | low | Clickjacking Protection: X-Frame-Options is not set at / |
| service:2million.htb:80/tcp | wapiti_mime_type_confusion | low | MIME Type Confusion: X-Content-Type-Options is not set at / |
| service:2million.htb:80/tcp | wapiti_unencrypted_channels | low | Unencrypted Channels: No HTTPS redirection for this host. All HTTP requests are served in clear text. at / |
| service:10.129.229.66:80/tcp | http_response | info | POST http://10.129.229.66:80/api/v1/invite/how/to/generate -> 301 | type text/html | redirect http://2million.htb/api/v1/invite/how/to/generate || body: <html>

<head><title>301 Moved Permanently</title></head>

<body>

<center><h1>301 Moved Permanently</h1></center>

<hr><center>nginx</center>

</body>

</html>

 |
| service:10.129.229.66:80/tcp | session_state | info | session cookies: ['PHPSESSID']; set this call: [] |
| service:10.129.229.66:80/tcp | web_endpoint | info | referenced in POST http://10.129.229.66:80/api/v1/invite/how/to/generate response: /title |
| service:10.129.229.66:80/tcp | web_endpoint | info | referenced in POST http://10.129.229.66:80/api/v1/invite/how/to/generate response: /head |
| service:10.129.229.66:80/tcp | web_endpoint | info | referenced in POST http://10.129.229.66:80/api/v1/invite/how/to/generate response: /h1 |
| service:10.129.229.66:80/tcp | web_endpoint | info | referenced in POST http://10.129.229.66:80/api/v1/invite/how/to/generate response: /center |
| service:10.129.229.66:80/tcp | web_endpoint | info | referenced in POST http://10.129.229.66:80/api/v1/invite/how/to/generate response: /body |
| service:10.129.229.66:80/tcp | web_endpoint | info | referenced in POST http://10.129.229.66:80/api/v1/invite/how/to/generate response: /html |
| service:10.129.229.66:80/tcp | web_content | info | [html 301] title: 301 Moved Permanently || body: <html>

<head><title>301 Moved Permanently</title></head>

<body>

<center><h1>301 Moved Permanently</h1></center>

<hr><center>nginx</center>

</body>

</html> |
| service:10.129.229.66:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/api/v1/invite/how/to/generate: /body |
| service:10.129.229.66:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/api/v1/invite/how/to/generate: /center |
| service:10.129.229.66:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/api/v1/invite/how/to/generate: /h1 |
| service:10.129.229.66:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/api/v1/invite/how/to/generate: /head |
| service:10.129.229.66:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/api/v1/invite/how/to/generate: /html |
| service:10.129.229.66:80/tcp | web_endpoint | info | referenced in http://10.129.229.66:80/api/v1/invite/how/to/generate: /title |
| service:10.129.229.66:80/tcp | wapiti_content_security_policy_configuration | low | Content Security Policy Configuration: CSP is not set for URL: http://10.129.229.66/ at / |
| service:10.129.229.66:80/tcp | wapiti_clickjacking_protection | low | Clickjacking Protection: X-Frame-Options is not set at / |
| service:10.129.229.66:80/tcp | wapiti_mime_type_confusion | low | MIME Type Confusion: X-Content-Type-Options is not set at / |
| service:10.129.229.66:80/tcp | wapiti_unencrypted_channels | low | Unencrypted Channels: No HTTPS redirection for this host. All HTTP requests are served in clear text. at / |
| service:2million.htb:80/tcp | session_state | info | session cookies: ['PHPSESSID']; set this call: [] |

## Impact
_No access or credentials captured._

## Opportunities (unpursued)
- Pending: 27 · unique: 27 · duplicates dropped: 75

## Remediation (suggested)
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'service_fingerprint' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'nmap_http_title' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'session_state' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_content_security_policy_configuration' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_clickjacking_protection' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_mime_type_confusion' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_unencrypted_channels' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'http_response' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'session_state' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'web_content' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'wapiti_content_security_policy_configuration' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'wapiti_clickjacking_protection' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'wapiti_mime_type_confusion' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.229.66:80/tcp** — Reduce the exposure behind 'wapiti_unencrypted_channels' on service:10.129.229.66:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'session_state' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_

## Decision trail
- Audit events: 128 · integrity verified: True
- By event: {'orchestrator': 73, 'gateway_decision': 28, 'execution_result': 27}

## Timeline
- turn 0 [-] **start**: engagement ENG-HTB-DARKNESS
- turn 1 [recon] **proposed**: tcp_scan -> 10.129.229.66
- turn 1 [recon] **executed**: tcp_scan status=ok +facts=5 +opps=27
- turn 2 [recon] **proposed**: tcp_scan -> 2million.htb
- turn 2 [recon] **executed**: tcp_scan status=ok +facts=0 +opps=0
- turn 2 [recon] **advance**: all installed tools tried drained phase 'recon'
- turn 3 [enumeration] **proposed**: service_scan -> 10.129.229.66
- turn 3 [enumeration] **executed**: service_scan status=ok +facts=0 +opps=0
- turn 4 [enumeration] **proposed**: http_enum -> 2million.htb
- turn 4 [enumeration] **executed**: http_enum status=ok +facts=2 +opps=0
- turn 5 [enumeration] **proposed**: service_scan -> 10.129.229.66
- turn 5 [enumeration] **executed**: service_scan status=ok +facts=0 +opps=0
- turn 6 [enumeration] **proposed**: vhost_fuzz -> 2million.htb
- turn 6 [enumeration] **executed**: vhost_fuzz status=ok +facts=0 +opps=0
- turn 7 [enumeration] **proposed**: web_content -> 2million.htb
- turn 7 [enumeration] **executed**: web_content status=ok +facts=22 +opps=0
- turn 8 [enumeration] **proposed**: ffuf -> 2million.htb
- turn 8 [enumeration] **executed**: ffuf status=ok +facts=15 +opps=0
- turn 9 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 9 [enumeration] **executed**: http_fetch status=ok +facts=40 +opps=0
- turn 10 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 10 [enumeration] **executed**: http_fetch status=ok +facts=8 +opps=0
- turn 11 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 11 [enumeration] **executed**: http_fetch status=ok +facts=34 +opps=0
- turn 12 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 12 [enumeration] **executed**: http_fetch status=ok +facts=2 +opps=0
- turn 13 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 13 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 14 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 14 [enumeration] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 15 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 15 [enumeration] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 16 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 16 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 17 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 17 [enumeration] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 18 [enumeration] **proposed**: gobuster -> 2million.htb
- turn 18 [enumeration] **executed**: gobuster status=error +facts=0 +opps=0
- turn 19 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 19 [enumeration] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 20 [enumeration] **proposed**: arjun -> 2million.htb
- turn 20 [enumeration] **executed**: arjun status=ok +facts=0 +opps=0
- turn 21 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 21 [enumeration] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 21 [enumeration] **advance**: too many non-executing turns (6) drained phase 'enumeration'
- turn 22 [exploit] **proposed**: http_request -> 2million.htb
- turn 22 [exploit] **executed**: http_request status=ok +facts=12 +opps=0
- turn 23 [exploit] **proposed**: sqlmap -> 2million.htb
- turn 23 [exploit] **executed**: sqlmap status=ok +facts=0 +opps=0
- turn 24 [exploit] **proposed**: wapiti -> 2million.htb
- turn 24 [exploit] **executed**: wapiti status=ok +facts=8 +opps=0
- turn 25 [exploit] **proposed**: login_fuzz -> 2million.htb
- turn 25 [exploit] **executed**: login_fuzz status=error +facts=0 +opps=0
- turn 26 [exploit] **proposed**: dalfox -> 2million.htb
- turn 26 [exploit] **denied**: approval denied by operator
- turn 27 [exploit] **proposed**: http_request -> 10.129.229.66
- turn 27 [exploit] **executed**: http_request status=ok +facts=16 +opps=0
- turn 28 [exploit] **proposed**: http_fetch -> 10.129.229.66
- turn 28 [exploit] **executed**: http_fetch status=ok +facts=14 +opps=0
- turn 29 [exploit] **proposed**: sqlmap -> 10.129.229.66
- turn 29 [exploit] **executed**: sqlmap status=ok +facts=0 +opps=0
- turn 30 [exploit] **proposed**: wapiti -> 10.129.229.66
- turn 30 [exploit] **executed**: wapiti status=ok +facts=8 +opps=0
- turn 31 [exploit] **proposed**: dalfox -> 10.129.229.66
- turn 31 [exploit] **executed**: dalfox status=ok +facts=0 +opps=0
- turn 32 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 32 [exploit] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 33 [exploit] **proposed**: http_request -> 2million.htb
- turn 33 [exploit] **executed**: http_request status=ok +facts=2 +opps=0
- turn 34 [exploit] **proposed**: login_fuzz -> 10.129.229.66
- turn 34 [exploit] **executed**: login_fuzz status=error +facts=0 +opps=0
- turn 35 [exploit] **advance**: model drained phase 'exploit'
- turn 35 [done] **stop**: all permitted phases drained (model surfaced no new reachable action); 27 opportunity(ies) left unpursued

---
_Generated by the CAPIS reporting component._

## LLM analysis of findings

## Attack-surface summary

The collected data shows two reachable services: SSH and HTTP on `10.129.229.66`. The HTTP application is also addressed as `2million.htb`; requests to the IP can redirect to that hostname, so checks should preserve and compare both hostnames. The web application exposes login, registration, invite, and API-related routes. The scan did not identify other services, but the data is limited to the listed ports and does not establish that the host’s full attack surface has been enumerated.

## Service observations and recommended checks

### SSH — `10.129.229.66:22/tcp`

- **Observed:** OpenSSH `8.9p1 Ubuntu 3ubuntu0.1`.
- **Security relevance:** SSH is remotely reachable. The banner identifies a specific Ubuntu package build, but the version string alone does not establish whether known issues apply: distribution patches may be backported. No authentication methods, SSH configuration, or account information were collected, so weak-authentication risk cannot be assessed.
- **Next non-intrusive check:** Confirm the installed package’s current security status against Ubuntu advisories and, if permitted, collect SSH negotiation details to identify enabled authentication methods and protocol settings. Do not infer vulnerability from the banner alone.

### HTTP — `10.129.229.66:80/tcp` and `2million.htb:80/tcp`

- **Observed:** The IP endpoint fingerprints as nginx and presents the title “Hack The Box :: Penetration Testing Labs.” The application sets a `PHPSESSID` cookie and sends `Cache-Control: no-store, no-cache, must-revalidate`. A request to the IP was observed redirecting to `http://2million.htb/...`.
- **Exposure and transport:** The application is served over plain HTTP, and the scan reported no HTTPS redirection. Credentials and session traffic therefore lack transport encryption when used over this channel. The observed cookie header includes `Path=/`; the collected response does not show `Secure`, `HttpOnly`, or `SameSite` attributes. Confirm cookie attributes across the relevant responses before treating their absence as established.
- **Application routes and access signals:** `/login` and `/register` returned `200`; `/home` and `/logout` returned `302`; `/api` returned `401`. These results indicate distinct public and access-controlled paths, but do not establish the full authentication or authorization model.
- **Invite/API behavior:** The `/invite` page references `/api/v1/invite/verify` and client-side JavaScript references invite-related API routes. A POST to `/api/v1/invite/how/to/generate` was observed returning `200` JSON that includes ROT13 encoding metadata and guidance referring to another API route. This is a noteworthy exposed workflow, but the collected data does not establish whether authentication is required, whether the behavior is intended, or whether it has security impact. The separate `/api` response of `401` does not resolve access control for these versioned routes.
- **Security headers:** The scan reported no Content Security Policy, `X-Frame-Options`, or `X-Content-Type-Options` on `/`. These are hardening gaps; the data does not demonstrate an exploitable consequence.
- **Next non-intrusive checks:** Compare responses for the IP and hostname, including redirect behavior, cookies, and security headers. Review the referenced JavaScript and document the invite workflow and API responses. Verify access requirements for the observed invite endpoints using benign requests and an unauthenticated session, and check whether the API documents or enforces rate limits. Review the login and registration flows for their stated authentication controls. Assess HTTPS availability and redirection without submitting credentials or creating accounts.

## Limits of the evidence

No successful login, account creation, SSH authentication attempt, or authorization bypass is documented. The findings support prioritizing web transport and invite/API access-control verification, but do not by themselves confirm a vulnerability.
