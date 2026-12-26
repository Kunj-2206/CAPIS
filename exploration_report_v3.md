# Exploration Report — ENG-HTB-DARKNESS

- **Outcome:** exploration_done — all permitted phases drained (model surfaced no new reachable action); 29 opportunity(ies) left unpursued
- **Turns:** 39 · **Final phase:** done
- **Coverage (diagnostic):** 100% — _DIAGNOSTIC ONLY — an estimate of the surface explored, not a guarantee that the target is fully assessed._

## Discovered state
- Hosts: 2
- Services: 3
- Identities: 0
- Credentials: 0
- Accesses: 1
- Findings: 111

## Budget
- Actions: 33 / 200
- Exploit actions: 12 / 30
- Time: 44.851 / 180 min

## Findings

| Subject | Class | Severity | Detail |
|---|---|---|---|
| service:10.129.4.185:80/tcp | service_fingerprint | info | service=nginx; http-title=Hack The Box :: Penetration Testing Labs |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.4.185:80/logout (Status 302, Size 0) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.4.185:80/register (Status 200, Size 4527) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.4.185:80/login (Status 200, Size 3704) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.4.185:80/api (Status 401, Size 0) |
| service:2million.htb:80/tcp | access_controlled | info | ffuf http://10.129.4.185:80/api -> 401: access-controlled (requires authentication). Once you hold a session, re-request or re-fuzz this endpoint authenticated. |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.4.185:80/home (Status 302, Size 0) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.4.185:80/404 (Status 200, Size 1674) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.4.185:80/invite (Status 200, Size 3859) |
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
| service:2million.htb:80/tcp | web_form | info | POST  fields=['code'] |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/invite: /api/v1/invite/verify |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/invite: /js/htb-frontend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/invite: /js/inviteapi.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/invite: /login |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/invite: /register |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/invite: https://www.hackthebox.eu |
| service:2million.htb:80/tcp | web_content | info | [javascript 200] interesting: eval(function(p,a,c,k,e,d){e=function(c){return c.toString(36)};if(!''.replace(/^/,String)){while(c--){d[c.toString(a)]=k[c]||c.toString(a)}k=[function(e){return d[e]}];e=function(){return'\\w+'};c=1} || body: eval(function(p,a,c,k,e,d){e=function(c){return c.toString(36)};if(!''.replace(/^/,String)){while(c--){d[c.toString(a)]=k[c]||c.toString(a)}k=[function(e){return d[e]}];e=function(){return'\\w+'};c=1};while(c--){if(k[c]){p=p.replace(new RegExp('\\b'+e(c)+'\\b','g'),k[c])}}return p}('1 i(4){h 8={"4":4};$.9({a:"7",5:"6",g:8,b:\'/d/e/n\',c:1(0){3.2(0)},f:1(0){3.2(0)}})}1 j(){$.9({a:"7",5:"6",b:\'/d/e/k/l/m\',c:1(0){3.2(0)},f:1(0){3.2(0)}})}',24,24,'response|function|log|console|code|dataType|json|POST|formData|ajax|type|url|success|api/v1|invite|error|data|var|verifyInviteCode|makeInviteCode|how|to|generate|verify'.split('|'),0,{})) |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/inviteapi.min.js: /d/e/k/l/m |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/inviteapi.min.js: /d/e/n |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/inviteapi.min.js: /v1 |
| service:2million.htb:80/tcp | web_content | info | [javascript 200] interesting: function hexToRgb(t){t=t.replace(/^#?([a-f\d])([a-f\d])([a-f\d])$/i,function(t,e,n,i){return e+e+n+n+i+i});var e=/^#?([a-f\d]{2})([a-f\d]{2})([a-f\d]{2})$/i.exec(t);return e?{r:parseInt(e[1],16),g:par | ;return t}),lt:a(function(t,e,n){for(var i=0>n?n+e:n;--i>=0;)t.push(i);return t}),gt:a(function(t,e,n){for(var i=0>n?n+e:n;++i<e;)t.push(i);return t})}},x.pseudos.nth=x.pseudos.eq;for(y in{radio:!0,ch | ot.fx.tick=function(){var t,e=0,n=ot.timers;for(Zt=ot.now();e<n.length;e++)(t=n[e])()||n[e]!==t||n.splice(e--,1);n.length||ot.fx.stop(),Zt=void 0},ot.fx.timer=function(t){ot.timers.push(t),t()?ot.fx.s || body: function hexToRgb(t){t=t.replace(/^#?([a-f\d])([a-f\d])([a-f\d])$/i,function(t,e,n,i){return e+e+n+n+i+i});var e=/^#?([a-f\d]{2})([a-f\d]{2})([a-f\d]{2})$/i.exec(t);return e?{r:parseInt(e[1],16),g:parseInt(e[2],16),b:parseInt(e[3],16)}:null}function clamp(t,e,n){return Math.min(Math.max(t,e),n)}function isInArray(t,e){return e.indexOf(t)>-1}if(function(t,e){"object"==typeof module&&"object"==typeof module.exports?module.exports=t.document?e(t,!0):function(t){if(!t.document)throw new Error("jQuery requires a window with a document");return e(t)}:e(t)}("undefined"!=typeof window?window:this,function(t,e){function n(t){var e=!!t&&"length"in t&&t.length,n=ot.type(t);return"function"!==n&&!ot.isWindow(t)&&("array"===n||0===e||"number"==typeof e&&e>0&&e-1 in t)}function i(t,e,n){if(ot.isFunction(e))return ot.grep(t,function(t,i){return!!e.call(t,i,t)!==n});if(e.nodeType)return ot.grep(t,function(t){return t===e!==n});if("string"==typeof e){if(dt.test(e))return ot.filter(e,t,n);e=ot.filter(e,t)}return ot.grep(t,function(t){return Z.call(e,t)>-1!==n})}function r(t,e){for(;(t=t[e])&&1!==t.nodeType;);return t}function o(t){var e={};return ot.each(t.match(gt)||[],function(t,n){e[n]=!0}),e}function s(){Q.removeEventListener("DOMContentLoaded",s),t.removeEventListener("load",s),ot.ready()}function a(){this.expando=ot.expando+a.uid++}function l(t |
| service:2million.htb:80/tcp | encoded_data | info | value=getElementsByTagName || opaque base64/hex-looking blob. DECODE this with the transform tool (arguments.data = its @ref from assets_you_hold, or this exact value, op=auto), then act on the result. A path inside encoded data is NOT a real endpoint until decoded. |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /1e3 |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /assets/particles.json |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /assets/particlesinline.json |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /checked |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /destroy |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /ecmascript |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /javascript |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /json |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /plain |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /png |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /queueHooks |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /right |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /show |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /top |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /x-ecmascript |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /x-www-form-urlencoded |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /xml |
| service:2million.htb:80/tcp | web_content | info | [html 405]  |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80 (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/login (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/invite (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/js/inviteapi.min.js (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/api/v1/invite/verify (Status 405) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/css/htb-frontpage.css (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/js/htb-frontend.min.js (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/css/htb-frontend.css (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/js/htb-frontpage.min.js (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/assets/particlesinline.json (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/assets/particles.json (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://2million.htb/404 |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/js/tooltip.js (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://2million.htb/ |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://2million.htb/css/htb-frontend.css |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://2million.htb/js/htb-frontend.min.js |
| service:2million.htb:80/tcp | web_content | info | [rendered 200] title: Hack The Box :: Penetration Testing Labs || rendered: Registration
Type your details below.
Invite code
Username
E-Mail
Password
Confirm password
Register |
| service:2million.htb:80/tcp | login_form | info | POST /api/v1/user/register fields=['code', 'username', 'email', 'password', 'password_confirmation'] |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/register: http://2million.htb/js/htb-frontend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/register: http://2million.htb/js/inviteapi.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/register: http://2million.htb/css/pe-icons/Pe-icon-7-stroke.woff?d7yf1v |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/register: http://2million.htb/assets/particles.json |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/register: http://2million.htb/assets/particlesinline.json |
| host:2million.htb | decoded_content | info | value=nlaLsltluazIfAhnUhtl | via auto->rot7 |
| service:2million.htb:80/tcp | web_path | info | gobuster: register (Status 200, Size 4527) |
| service:2million.htb:80/tcp | web_path | info | gobuster: login (Status 200, Size 3704) |
| service:2million.htb:80/tcp | web_path | info | gobuster: api (Status 401, Size 0) |
| service:2million.htb:80/tcp | access_controlled | info | gobuster api -> 401: access-controlled (requires authentication). Once you hold a session, re-request or re-fuzz this endpoint authenticated. |
| service:2million.htb:80/tcp | web_path | info | gobuster: 404 (Status 200, Size 1674) |
| service:2million.htb:80/tcp | web_path | info | gobuster: Database.php (Status 200, Size 0) |
| service:2million.htb:80/tcp | web_path | info | gobuster: invite (Status 200, Size 3859) |
| service:10.129.4.185:80/tcp | web_content | info | [html 301] title: 301 Moved Permanently || body: <html>
<head><title>301 Moved Permanently</title></head>
<body>
<center><h1>301 Moved Permanently</h1></center>
<hr><center>nginx</center>
</body>
</html> |
| service:10.129.4.185:80/tcp | redirect_retarget | info | html http://10.129.4.185:80/api/v1/invite/how/to/generate -> 301 redirects to host '2million.htb'. Re-issue the request targeting '2million.htb' (the hostname), not the IP — a name-based vhost 301s bare-IP requests. |
| service:10.129.4.185:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/api/v1/invite/how/to/generate: /center |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.4.185:80/api/v1/invite/how/to/generate -> 200 | type application/json | SENT POST content-type=none || body: {"0":200,"success":1,"data":{"data":"Va beqre gb trarengr gur vaivgr pbqr, znxr n CBFG erdhrfg gb \/ncv\/i1\/vaivgr\/trarengr","enctype":"ROT13"},"hint":"Data is encrypted ... We should probbably check the encryption type in order to decrypt it..."} |
| service:2million.htb:80/tcp | session_state | info | session cookies: ['PHPSESSID']; set this call: [] |
| service:2million.htb:80/tcp | encoded_data | info | value=Va beqre gb trarengr gur vaivgr pbqr, znxr n CBFG erdhrfg gb /ncv/i1/vaivgr/trarengr || response declares enctype='ROT13'. DECODE this with the transform tool (arguments.data = its @ref from assets_you_hold, or this exact value, op=rot13), then act on the result. A path inside encoded data is NOT a real endpoint until decoded. |
| host:10.129.4.185 | decoded_content | info | value=In order to generate the invite code, make a POST request to /api/v1/invite/generate | via auto->rot13 |
| host:10.129.4.185 | web_endpoint | info | revealed by decode (auto): /api/v1/invite/generate |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.4.185:80/api/v1/invite/generate -> 200 | type application/json | SENT POST content-type=application/json || body: {"0":200,"success":1,"data":{"code":"RzlBMEgtMExCOVktSVU4R1UtUzVaUEo=","format":"encoded"}} |
| service:2million.htb:80/tcp | encoded_data | info | value=RzlBMEgtMExCOVktSVU4R1UtUzVaUEo= || response declares format='encoded'. DECODE this with the transform tool (arguments.data = its @ref from assets_you_hold, or this exact value, op=auto), then act on the result. A path inside encoded data is NOT a real endpoint until decoded. |
| service:2million.htb:80/tcp | decoded_content | info | value=LtfVGYanGYrWIPenMPO4L1OnOtPuOYi= | via auto->rot20 |
| service:2million.htb:80/tcp | decoded_content | info | value=G9A0H-0LB9Y-IU8GU-S5ZPJ | via auto->base64 |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.4.185:80/api/v1/user/register -> 302 | type text/html | redirect /login | SENT POST content-type=application/x-www-form-urlencoded fields=['code', 'username', 'email', 'password', 'password_confirmation'] |
| service:2million.htb:80/tcp | auth_success | info | POST http://10.129.4.185:80/api/v1/user/register -> 302: looks SUCCESSFUL (registration). Account created — now LOG IN with the credentials you submitted. |
| service:2million.htb:80/tcp | http_response | info | browser act -> http://2million.htb/login [200] | steps: fill(failed), fill, submit || rendered: Login
Type your credentials below.
E-Mail
Password
Remember me
Login
If you don't remember your password click here. |
| service:2million.htb:80/tcp | session_state | info | browser session cookies: ['PHPSESSID'] |
| service:2million.htb:80/tcp | login_form | info | POST /api/v1/user/login fields=['email', 'password', 'remember'] |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/login: http://2million.htb/js/htb-frontend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/login: http://2million.htb/css/pe-icons/Pe-icon-7-stroke.woff?d7yf1v |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/login: http://2million.htb/assets/particles.json |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/login: http://2million.htb/assets/particlesinline.json |
| service:2million.htb:80/tcp | wapiti_content_security_policy_configuration | low | Content Security Policy Configuration: CSP is not set for URL: http://10.129.4.185/ at / |
| service:2million.htb:80/tcp | wapiti_clickjacking_protection | low | Clickjacking Protection: X-Frame-Options is not set at / |
| service:2million.htb:80/tcp | wapiti_mime_type_confusion | low | MIME Type Confusion: X-Content-Type-Options is not set at / |
| service:2million.htb:80/tcp | wapiti_unencrypted_channels | low | Unencrypted Channels: No HTTPS redirection for this host. All HTTP requests are served in clear text. at / |
| service:2million.htb:80/tcp | login_form | info | login form at http://10.129.4.185:80/api/v1/user/login (user='email' pass='password') |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.4.185:80/api/v1/user/login -> 302 | type text/html | redirect /home | SENT POST content-type=application/x-www-form-urlencoded fields=['email', 'password', 'remember'] |
| service:2million.htb:80/tcp | auth_success | info | POST http://10.129.4.185:80/api/v1/user/login -> 302: looks SUCCESSFUL (login). Authenticated session established — reuse it. |
| service:10.129.4.185:80/tcp | http_response | info | POST http://10.129.4.185:80/api/v1/invite/generate -> 301 | type text/html | redirect http://2million.htb/api/v1/invite/generate | SENT POST content-type=none || body: <html>
<head><title>301 Moved Permanently</title></head>
<body>
<center><h1>301 Moved Permanently</h1></center>
<hr><center>nginx</center>
</body>
</html>
 |
| service:10.129.4.185:80/tcp | session_state | info | session cookies: ['PHPSESSID']; set this call: [] |
| service:10.129.4.185:80/tcp | redirect_retarget | info | POST http://10.129.4.185:80/api/v1/invite/generate -> 301 redirects to host '2million.htb'. Re-issue the request targeting '2million.htb' (the hostname), not the IP — a name-based vhost 301s bare-IP requests. |
| service:10.129.4.185:80/tcp | web_endpoint | info | referenced in POST http://10.129.4.185:80/api/v1/invite/generate response: /center |
| service:2million.htb:80/tcp | http_response | info | GET http://10.129.4.185:80/api -> 200 | type application/json | SENT GET content-type=none || body: {"\/api\/v1":"Version 1 of the API"} |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in GET http://10.129.4.185:80/api response: /api |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in GET http://10.129.4.185:80/api response: /v1 |
| service:10.129.4.185:80/tcp | wapiti_content_security_policy_configuration | low | Content Security Policy Configuration: CSP is not set for URL: http://10.129.4.185/ at / |
| service:10.129.4.185:80/tcp | wapiti_clickjacking_protection | low | Clickjacking Protection: X-Frame-Options is not set at / |
| service:10.129.4.185:80/tcp | wapiti_mime_type_confusion | low | MIME Type Confusion: X-Content-Type-Options is not set at / |
| service:10.129.4.185:80/tcp | wapiti_unencrypted_channels | low | Unencrypted Channels: No HTTPS redirection for this host. All HTTP requests are served in clear text. at / |

## Impact
- Access on 2million.htb (user) via None

## Opportunities (unpursued)
- Pending: 29 · unique: 29 · duplicates dropped: 88

## Remediation (suggested)
- **service:10.129.4.185:80/tcp** — Reduce the exposure behind 'service_fingerprint' on service:10.129.4.185:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'access_controlled' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_form' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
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
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'encoded_data' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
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
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'login_form' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:2million.htb** — Reduce the exposure behind 'decoded_content' on host:2million.htb; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'access_controlled' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.4.185:80/tcp** — Reduce the exposure behind 'web_content' on service:10.129.4.185:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.4.185:80/tcp** — Reduce the exposure behind 'redirect_retarget' on service:10.129.4.185:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.4.185:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:10.129.4.185:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'session_state' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'encoded_data' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.4.185** — Reduce the exposure behind 'decoded_content' on host:10.129.4.185; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.4.185** — Reduce the exposure behind 'web_endpoint' on host:10.129.4.185; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'encoded_data' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'decoded_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'decoded_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'auth_success' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'session_state' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'login_form' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_content_security_policy_configuration' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_clickjacking_protection' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_mime_type_confusion' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_unencrypted_channels' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'login_form' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'auth_success' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.4.185:80/tcp** — Reduce the exposure behind 'http_response' on service:10.129.4.185:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.4.185:80/tcp** — Reduce the exposure behind 'session_state' on service:10.129.4.185:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.4.185:80/tcp** — Reduce the exposure behind 'redirect_retarget' on service:10.129.4.185:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.4.185:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:10.129.4.185:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.4.185:80/tcp** — Reduce the exposure behind 'wapiti_content_security_policy_configuration' on service:10.129.4.185:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.4.185:80/tcp** — Reduce the exposure behind 'wapiti_clickjacking_protection' on service:10.129.4.185:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.4.185:80/tcp** — Reduce the exposure behind 'wapiti_mime_type_confusion' on service:10.129.4.185:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.4.185:80/tcp** — Reduce the exposure behind 'wapiti_unencrypted_channels' on service:10.129.4.185:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_

## Decision trail
- Audit events: 145 · integrity verified: True
- By event: {'orchestrator': 79, 'gateway_decision': 33, 'execution_result': 33}

## Timeline
- turn 0 [-] **start**: engagement ENG-HTB-DARKNESS
- turn 1 [recon] **proposed**: tcp_scan -> 10.129.4.185
- turn 1 [recon] **executed**: tcp_scan status=ok +facts=5 +opps=29
- turn 2 [recon] **proposed**: tcp_scan -> 2million.htb
- turn 2 [recon] **executed**: tcp_scan status=ok +facts=0 +opps=0
- turn 2 [recon] **advance**: all installed tools tried drained phase 'recon'
- turn 3 [enumeration] **proposed**: service_scan -> 10.129.4.185
- turn 3 [enumeration] **executed**: service_scan status=ok +facts=0 +opps=0
- turn 4 [enumeration] **proposed**: http_enum -> 2million.htb
- turn 4 [enumeration] **executed**: http_enum status=ok +facts=2 +opps=0
- turn 5 [enumeration] **proposed**: vhost_fuzz -> 2million.htb
- turn 5 [enumeration] **executed**: vhost_fuzz status=ok +facts=0 +opps=0
- turn 6 [enumeration] **proposed**: ffuf -> 2million.htb
- turn 6 [enumeration] **executed**: ffuf status=ok +facts=17 +opps=0
- turn 7 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 7 [enumeration] **executed**: http_fetch status=ok +facts=16 +opps=0
- turn 8 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 8 [enumeration] **executed**: http_fetch status=ok +facts=8 +opps=0
- turn 9 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 9 [enumeration] **executed**: http_fetch status=ok +facts=38 +opps=0
- turn 10 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 10 [enumeration] **executed**: http_fetch status=ok +facts=2 +opps=0
- turn 11 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 11 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 12 [enumeration] **proposed**: katana -> 2million.htb
- turn 12 [enumeration] **executed**: katana status=ok +facts=32 +opps=0
- turn 13 [enumeration] **proposed**: browser_fetch -> 2million.htb
- turn 13 [enumeration] **executed**: browser_fetch status=ok +facts=14 +opps=0
- turn 14 [enumeration] **proposed**: service_scan -> 10.129.4.185
- turn 14 [enumeration] **executed**: service_scan status=ok +facts=0 +opps=0
- turn 15 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 15 [enumeration] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 16 [enumeration] **proposed**: transform -> 2million.htb
- turn 16 [enumeration] **executed**: transform status=ok +facts=2 +opps=0
- turn 17 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 17 [enumeration] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 18 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 18 [enumeration] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 19 [enumeration] **proposed**: arjun -> 2million.htb
- turn 19 [enumeration] **executed**: arjun status=ok +facts=0 +opps=0
- turn 20 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 20 [enumeration] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 21 [enumeration] **proposed**: gobuster -> 2million.htb
- turn 21 [enumeration] **executed**: gobuster status=ok +facts=14 +opps=0
- turn 22 [enumeration] **proposed**: http_fetch -> 10.129.4.185
- turn 22 [enumeration] **executed**: http_fetch status=ok +facts=6 +opps=0
- turn 23 [enumeration] **proposed**: web_content -> 2million.htb
- turn 23 [enumeration] **executed**: web_content status=ok +facts=0 +opps=0
- turn 24 [enumeration] **advance**: model drained phase 'enumeration'
- turn 25 [exploit] **proposed**: http_request -> 2million.htb
- turn 25 [exploit] **executed**: http_request status=ok +facts=6 +opps=0
- turn 26 [exploit] **proposed**: transform -> 10.129.4.185
- turn 26 [exploit] **executed**: transform status=ok +facts=4 +opps=0
- turn 27 [exploit] **proposed**: http_request -> 2million.htb
- turn 27 [exploit] **executed**: http_request status=ok +facts=4 +opps=0
- turn 28 [exploit] **proposed**: transform -> 2million.htb
- turn 28 [exploit] **executed**: transform status=ok +facts=4 +opps=0
- turn 29 [exploit] **proposed**: http_request -> 2million.htb
- turn 29 [exploit] **executed**: http_request status=ok +facts=4 +opps=0
- turn 30 [exploit] **proposed**: browser_action -> 2million.htb
- turn 30 [exploit] **executed**: browser_action status=ok +facts=14 +opps=0
- turn 31 [exploit] **proposed**: sqlmap -> 2million.htb
- turn 31 [exploit] **executed**: sqlmap status=ok +facts=0 +opps=0
- turn 32 [exploit] **proposed**: wapiti -> 2million.htb
- turn 32 [exploit] **executed**: wapiti status=ok +facts=8 +opps=0
- turn 33 [exploit] **proposed**: dalfox -> 2million.htb
- turn 33 [exploit] **executed**: dalfox status=ok +facts=0 +opps=0
- turn 34 [exploit] **proposed**: login_fuzz -> 2million.htb
- turn 34 [exploit] **executed**: login_fuzz status=ok +facts=2 +opps=0
- turn 35 [exploit] **proposed**: http_request -> 2million.htb
- turn 35 [exploit] **executed**: http_request status=ok +facts=4 +opps=0
- turn 36 [exploit] **proposed**: http_request -> 10.129.4.185
- turn 36 [exploit] **executed**: http_request status=ok +facts=8 +opps=0
- turn 37 [exploit] **proposed**: http_request -> 2million.htb
- turn 37 [exploit] **executed**: http_request status=ok +facts=6 +opps=0
- turn 38 [exploit] **proposed**: wapiti -> 10.129.4.185
- turn 38 [exploit] **executed**: wapiti status=ok +facts=8 +opps=0
- turn 39 [exploit] **advance**: model drained phase 'exploit'
- turn 39 [done] **stop**: all permitted phases drained (model surfaced no new reachable action); 29 opportunity(ies) left unpursued

---
_Generated by the CAPIS reporting component._

## LLM analysis of findings

## Findings analysis

### Attack-surface summary

The collected data identifies two exposed services on **10.129.4.185**: SSH on **10.129.4.185:22/tcp** and HTTP on **10.129.4.185:80/tcp**. The HTTP service is nginx and redirects requests made to the IP address to the name-based virtual host **2million.htb**. The two HTTP entries therefore appear to describe the same web application, not separate services.

The web application exposes login, registration, invitation, and API functionality. Recon also observed successful invite generation, account registration, and login. These are meaningful authorization and transport-security review areas, but the data does not establish a vulnerability beyond the observations noted below. No HTTPS service, SSH authentication policy, or application/platform version was collected, so conclusions in those areas are limited.

### Service observations and recommended checks

#### SSH — `10.129.4.185:22/tcp`

- **Exposure/version:** OpenSSH `8.9p1 Ubuntu 3ubuntu0.1` is exposed. This identifies the reported package build, but does not establish whether the host is vulnerable to any particular issue; Ubuntu may apply security fixes through package revisions.
- **Authentication risk:** No authentication methods, password policy, account names, or SSH configuration were collected. There is no evidence here of default credentials or weak authentication.
- **Recommended non-intrusive checks:** Confirm the installed Ubuntu package revision and security-update status with the system owner or through authorized inventory. Review SSH’s advertised authentication methods and protocol algorithms, then compare the effective configuration with the organization’s hardening baseline. Confirm that SSH access is intended to be reachable from the engagement network.

#### HTTP application — `2million.htb:80/tcp` (nginx at `10.129.4.185:80/tcp`)

- **Name-based virtual host:** Requests to the IP redirect to `2million.htb`; testing by IP alone can therefore produce different results. Use the hostname consistently when validating application behavior.
- **Cleartext transport:** The scanner reported no HTTPS redirection, and login and registration endpoints were observed over HTTP. Credentials and the `PHPSESSID` session cookie may therefore traverse the network in cleartext. No HTTPS listener or TLS configuration was included in the collected data, so verify separately whether HTTPS is available and intended.
- **Registration and invitation flow:** `/register` and `/login` return pages, and the registration and login API routes were identified. Recon also observed a successful `POST /api/v1/invite/generate` response without a session cookie being set for that request; the returned data contained an invite code. Registration and login then appeared successful. If invitation codes are intended to restrict account creation, publicly accessible invite generation may undermine that control. Confirm that this behavior is intended and that generation is properly authorized, rate-limited, and audited. The data does not establish the application’s intended policy.
- **API access observations:** `/api` was reported as `401` during path discovery, while a later GET to `/api` returned a JSON API-version response. These results concern the API root and may reflect differences in request context; they do not show that the entire API is either public or protected. The invite verification route returned `405` when accessed by GET, consistent with a method-specific endpoint. The collected JavaScript references invite verification and generation routes. Validate the behavior of these routes using their intended methods, comparing unauthenticated requests with an authorized session; avoid assuming that the root response represents access control on all API routes.
- **Authenticated functionality:** A `302` from the login endpoint redirected to `/home`, and the browser session recorded a `PHPSESSID` cookie. This is consistent with a successful login, but the cookie’s `Secure`, `HttpOnly`, and `SameSite` attributes were not recorded. Review those attributes, session renewal and invalidation behavior, and the application’s password and account-recovery controls.
- **Security headers:** Scanner findings at `/` report no CSP, `X-Frame-Options`, or `X-Content-Type-Options`. These are hardening observations, not evidence of an exploitable issue by themselves. Check the headers on login, registration, and authenticated pages as well; the collected results cover only the root URL.
- **Other discovered paths:** `/logout`, `/home`, `/404`, and `/Database.php` were observed. The `Database.php` response had a reported size of zero; this alone does not demonstrate source disclosure or database exposure. Confirm the response and access behavior with a simple request and inspect the application’s intended routing rather than inferring risk from the path name.

**Recommended next checks:** Confirm whether HTTPS is supported and enforceable, inspect response headers and session-cookie attributes across the authentication flow, and review the invite-generation and registration authorization rules with the application owner. Once an authorized session is available, perform low-impact endpoint discovery against the API using the application’s published client references and compare results with unauthenticated access. The collected data does not establish rate limits, password-strength requirements, account-recovery behavior, or the scope of authenticated API access; those remain to be verified.
