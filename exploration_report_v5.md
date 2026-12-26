# Exploration Report — ENG-HTB-DARKNESS

- **Outcome:** exploration_done — all permitted phases drained (model surfaced no new reachable action); 31 opportunity(ies) left unpursued
- **Turns:** 56 · **Final phase:** done
- **Coverage (diagnostic):** 100% — _DIAGNOSTIC ONLY — an estimate of the surface explored, not a guarantee that the target is fully assessed._

## Discovered state
- Hosts: 2
- Services: 3
- Identities: 3
- Credentials: 2
- Accesses: 1
- Findings: 120

## Budget
- Actions: 45 / 200
- Exploit actions: 14 / 30
- Time: 15.415 / 180 min

## Findings

| Subject | Class | Severity | Detail |
|---|---|---|---|
| service:10.129.9.116:80/tcp | service_fingerprint | info | service=nginx; http-title=Hack The Box :: Penetration Testing Labs |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.9.116:80/logout (Status 302, Size 0) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.9.116:80/register (Status 200, Size 4527) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.9.116:80/login (Status 200, Size 3704) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.9.116:80/api (Status 401, Size 0) |
| service:2million.htb:80/tcp | access_controlled | info | ffuf http://10.129.9.116:80/api -> 401: access-controlled (requires authentication). Once you hold a session, re-request or re-fuzz this endpoint authenticated. |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.9.116:80/home (Status 302, Size 0) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.9.116:80/404 (Status 200, Size 1674) |
| service:2million.htb:80/tcp | web_path | info | ffuf: http://10.129.9.116:80/invite (Status 200, Size 3859) |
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
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/invite: /api/v1/invite/verify |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/invite: /js/htb-frontend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/invite: /js/inviteapi.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/invite: /login |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/invite: /register |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/invite: https://www.hackthebox.eu |
| service:2million.htb:80/tcp | web_content | info | [javascript 200] interesting: eval(function(p,a,c,k,e,d){e=function(c){return c.toString(36)};if(!''.replace(/^/,String)){while(c--){d[c.toString(a)]=k[c]||c.toString(a)}k=[function(e){return d[e]}];e=function(){return'\\w+'};c=1} || body: eval(function(p,a,c,k,e,d){e=function(c){return c.toString(36)};if(!''.replace(/^/,String)){while(c--){d[c.toString(a)]=k[c]||c.toString(a)}k=[function(e){return d[e]}];e=function(){return'\\w+'};c=1};while(c--){if(k[c]){p=p.replace(new RegExp('\\b'+e(c)+'\\b','g'),k[c])}}return p}('1 i(4){h 8={"4":4};$.9({a:"7",5:"6",g:8,b:\'/d/e/n\',c:1(0){3.2(0)},f:1(0){3.2(0)}})}1 j(){$.9({a:"7",5:"6",b:\'/d/e/k/l/m\',c:1(0){3.2(0)},f:1(0){3.2(0)}})}',24,24,'response|function|log|console|code|dataType|json|POST|formData|ajax|type|url|success|api/v1|invite|error|data|var|verifyInviteCode|makeInviteCode|how|to|generate|verify'.split('|'),0,{})) |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/js/inviteapi.min.js: /d/e/k/l/m |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/js/inviteapi.min.js: /d/e/n |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/js/inviteapi.min.js: /v1 |
| service:2million.htb:80/tcp | web_content | info | [html 405]  |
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
| service:2million.htb:80/tcp | web_content | info | [html 200] title: Hack The Box :: Penetration Testing Labs || comments: Core CSS | Wrapper | Main content | End main content | End wrapper || interesting: <h3>Login</h3> | <form id="loginForm" role="form" method="POST" action="/api/v1/user/login"> | <label class="control-label" for="password">Password</label> | <input type="password" placeholder="" required="" value="" name="password" id="password" class="form-control"> | <button class="btn btn-accent pull-right">Login</button> | <span class="help-block small text-center">If you don't remember your password click <a href="#">here</a>.</span> || body: <!DOCTYPE html>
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
        <div class="container-center animated slideInDown centerbox">
            <div class="view-header">
                <div class="header-icon">
                    <i class="pe page-header-icon pe-7s-unlock"></i>
                </div>
                <div class="header-title">
                    <h3>Login</h3>
                    <small>
                  |
| service:2million.htb:80/tcp | login_form | info | POST /api/v1/user/login fields=['email', 'password', 'remember'] |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/login: /api/v1/user/login |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/login: /js/htb-frontend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/login: https://www.hackthebox.eu |
| service:2million.htb:80/tcp | dead_end | info | The application answers unknown paths with a catch-all dead-end (404 / redirect to /404). Unconfirmed single-path guesses dead-end here; pursue CONFIRMED leads (access-controlled endpoints, declared API routes, forms) instead. |
| service:2million.htb:80/tcp | web_content | info | [javascript 200] interesting: function hexToRgb(t){t=t.replace(/^#?([a-f\d])([a-f\d])([a-f\d])$/i,function(t,e,n,i){return e+e+n+n+i+i});var e=/^#?([a-f\d]{2})([a-f\d]{2})([a-f\d]{2})$/i.exec(t);return e?{r:parseInt(e[1],16),g:par | ;return t}),lt:a(function(t,e,n){for(var i=0>n?n+e:n;--i>=0;)t.push(i);return t}),gt:a(function(t,e,n){for(var i=0>n?n+e:n;++i<e;)t.push(i);return t})}},x.pseudos.nth=x.pseudos.eq;for(y in{radio:!0,ch | ot.fx.tick=function(){var t,e=0,n=ot.timers;for(Zt=ot.now();e<n.length;e++)(t=n[e])()||n[e]!==t||n.splice(e--,1);n.length||ot.fx.stop(),Zt=void 0},ot.fx.timer=function(t){ot.timers.push(t),t()?ot.fx.s || body: function hexToRgb(t){t=t.replace(/^#?([a-f\d])([a-f\d])([a-f\d])$/i,function(t,e,n,i){return e+e+n+n+i+i});var e=/^#?([a-f\d]{2})([a-f\d]{2})([a-f\d]{2})$/i.exec(t);return e?{r:parseInt(e[1],16),g:parseInt(e[2],16),b:parseInt(e[3],16)}:null}function clamp(t,e,n){return Math.min(Math.max(t,e),n)}function isInArray(t,e){return e.indexOf(t)>-1}if(function(t,e){"object"==typeof module&&"object"==typeof module.exports?module.exports=t.document?e(t,!0):function(t){if(!t.document)throw new Error("jQuery requires a window with a document");return e(t)}:e(t)}("undefined"!=typeof window?window:this,function(t,e){function n(t){var e=!!t&&"length"in t&&t.length,n=ot.type(t);return"function"!==n&&!ot.isWindow(t)&&("array"===n||0===e||"number"==typeof e&&e>0&&e-1 in t)}function i(t,e,n){if(ot.isFunction(e))return ot.grep(t,function(t,i){return!!e.call(t,i,t)!==n});if(e.nodeType)return ot.grep(t,function(t){return t===e!==n});if("string"==typeof e){if(dt.test(e))return ot.filter(e,t,n);e=ot.filter(e,t)}return ot.grep(t,function(t){return Z.call(e,t)>-1!==n})}function r(t,e){for(;(t=t[e])&&1!==t.nodeType;);return t}function o(t){var e={};return ot.each(t.match(gt)||[],function(t,n){e[n]=!0}),e}function s(){Q.removeEventListener("DOMContentLoaded",s),t.removeEventListener("load",s),ot.ready()}function a(){this.expando=ot.expando+a.uid++}function l(t |
| service:2million.htb:80/tcp | encoded_data | info | value=getElementsByTagName || opaque base64/hex-looking blob. DECODE this with the transform tool (arguments.data = its @ref from assets_you_hold, or this exact value, op=auto), then act on the result. A path inside encoded data is NOT a real endpoint until decoded. |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/js/htb-frontend.min.js: /1e3 |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/js/htb-frontend.min.js: /assets/particles.json |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/js/htb-frontend.min.js: /assets/particlesinline.json |
| service:2million.htb:80/tcp | web_content | info | [html 401]  |
| service:2million.htb:80/tcp | access_controlled | info | http://10.129.9.116:80/api -> 401: access-controlled (requires authentication). Once you hold a session, re-request or re-fuzz this endpoint authenticated. |
| service:2million.htb:80/tcp | decoded_content | info | value=nlaLsltluazIfAhnUhtl | via auto->rot7 |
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
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/register: /api/v1/user/register |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/invite: http://2million.htb/assets/particles.json |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/register: /js/inviteapi.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.9.116:80/register: https://www.hackthebox.eu |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.9.116:80 (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.9.116:80/invite (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.9.116:80/login (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.9.116:80/js/inviteapi.min.js (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.9.116:80/api/v1/invite/verify (Status 405) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.9.116:80/css/htb-frontpage.css (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.9.116:80/js/htb-frontpage.min.js (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.9.116:80/js/htb-frontend.min.js (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.9.116:80/css/htb-frontend.css (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.9.116:80/assets/particlesinline.json (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.9.116:80/assets/particles.json (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://2million.htb/404 |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.9.116:80/css/github.com/necolas/normalize.css (Status 200) |
| service:2million.htb:80/tcp | web_content | info | [html 302]  |
| service:2million.htb:80/tcp | web_content | info | [rendered 200] title: Hack The Box :: Penetration Testing Labs || rendered: Hi!
Feel free to hack your way in :)
Invite Code
Sign Up
If you are already a member click here to login. |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/invite: /login |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/invite: http://2million.htb/js/htb-frontend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/invite: http://2million.htb/js/inviteapi.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/invite: http://2million.htb/css/pe-icons/Pe-icon-7-stroke.woff?d7yf1v |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/invite: http://2million.htb/assets/particlesinline.json |
| service:10.129.9.116:22/tcp | foothold | info | Execution foothold on 10.129.9.116 as admin via ssh. Commands run here. Enumerate the host for ALL escalation paths with local_enum (sudo, SUID, cron, writable files, capabilities, kernel, credentials), then act on the one that fits with host_exec. |
| service:10.129.9.116:22/tcp | command_result | info | [ssh exit=0] $ id || uid=1000(admin) gid=1000(admin) groups=1000(admin)
 |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.9.116:80/api/v1/invite/how/to/generate -> 200 | len 249 | type application/json | SENT POST content-type=application/json body_bytes=2 || body: {"0":200,"success":1,"data":{"data":"Va beqre gb trarengr gur vaivgr pbqr, znxr n CBFG erdhrfg gb \/ncv\/i1\/vaivgr\/trarengr","enctype":"ROT13"},"hint":"Data is encrypted ... We should probbably check the encryption type in order to decrypt it..."} |
| service:2million.htb:80/tcp | action_result | info | POST http://10.129.9.116:80/api/v1/invite/how/to/generate succeeded (request accepted). This lever is pulled; do not keep re-sending it. |
| service:2million.htb:80/tcp | session_state | info | session cookies: ['PHPSESSID']; set this call: []; fingerprint: PHPSESSID=d23776c3 |
| service:2million.htb:80/tcp | encoded_data | info | value=Va beqre gb trarengr gur vaivgr pbqr, znxr n CBFG erdhrfg gb /ncv/i1/vaivgr/trarengr || response declares enctype='ROT13'. DECODE this with the transform tool (arguments.data = its @ref from assets_you_hold, or this exact value, op=rot13), then act on the result. A path inside encoded data is NOT a real endpoint until decoded. |
| host:2million.htb | decoded_content | info | value=In order to generate the invite code, make a POST request to /api/v1/invite/generate | via rot13->rot13 |
| host:2million.htb | web_endpoint | info | revealed by decode (rot13): /api/v1/invite/generate |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.9.116:80/api/v1/invite/generate -> 200 | len 91 | type application/json | SENT POST content-type=none || body: {"0":200,"success":1,"data":{"code":"MTczMVYtN0kyRjUtQTUwTTAtU1k4RjA=","format":"encoded"}} |
| service:2million.htb:80/tcp | action_result | info | POST http://10.129.9.116:80/api/v1/invite/generate succeeded (request accepted). This lever is pulled; do not keep re-sending it. |
| service:2million.htb:80/tcp | encoded_data | info | value=MTczMVYtN0kyRjUtQTUwTTAtU1k4RjA= || response declares format='encoded'. DECODE this with the transform tool (arguments.data = its @ref from assets_you_hold, or this exact value, op=auto), then act on the result. A path inside encoded data is NOT a real endpoint until decoded. |
| service:2million.htb:80/tcp | http_response | info | GET http://10.129.9.116:80/api -> 401 | len 0 | type text/html | SENT GET content-type=none |
| service:2million.htb:80/tcp | access_controlled | info | GET http://10.129.9.116:80/api -> 401: access-controlled (requires authentication). Once you hold a session, re-request or re-fuzz this endpoint authenticated. |
| service:2million.htb:80/tcp | decoded_content | info | value=GNwtGPSnH0esLdOnKNOqNNUnO1e4LdU= | via auto->rot20 |
| service:2million.htb:80/tcp | decoded_content | info | value=1731V-7I2F5-A50M0-SY8F0 | via auto->base64 |
| service:10.129.9.116:22/tcp | harvested_credential | info | Credential 'PWD' found in local_enum (env / .env file); held out-of-KG as @cred1. REUSE candidate: try it on this host's other services (e.g. SSH) with host_exec channel=ssh. |
| service:10.129.9.116:22/tcp | harvested_credential | info | Credential 'DB_PASSWORD' for user 'admin' found in local_enum (env / .env file); held out-of-KG as @cred2. REUSE candidate: try it on this host's other services (e.g. SSH) with host_exec channel=ssh. |
| service:10.129.9.116:22/tcp | privesc_lead | info | kernel / OS version: Linux 2million 5.15.70-051570-generic #202209231339 SMP Fri Sep 23 13:45:37 UTC 2022 x86_64 x86_64 x86_64 GNU/Linux
PRETTY_NAME="Ubuntu 22.04.2 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.2 LTS (Jammy Jellyfish)"
VERSION_CODENAME=jammy
ID=ubuntu
ID_LI |
| service:10.129.9.116:22/tcp | privesc_lead | info | sudo version: Sudo version 1.9.9 |
| service:10.129.9.116:22/tcp | privesc_lead | info | group memberships (e.g. docker/lxd/disk/adm can mean root): admin |
| service:10.129.9.116:22/tcp | privesc_lead | info | SUID binaries: /snap/snapd/19122/usr/lib/snapd/snap-confine
/snap/core20/1891/usr/bin/chfn
/snap/core20/1891/usr/bin/chsh
/snap/core20/1891/usr/bin/gpasswd
/snap/core20/1891/usr/bin/mount
/snap/core20/1891/usr/bin/newgrp
/snap/core20/1891/usr/bin/passwd
/snap/core20/1891/usr |
| service:10.129.9.116:22/tcp | privesc_lead | info | SGID binaries: /snap/core20/1891/usr/bin/chage
/snap/core20/1891/usr/bin/expiry
/snap/core20/1891/usr/bin/ssh-agent
/snap/core20/1891/usr/bin/wall
/snap/core20/1891/usr/sbin/pam_extrausers_chkpwd
/snap/core20/1891/usr/sbin/unix_chkpwd
/usr/bin/wall
/usr/bin/ssh-agent
/usr/bi |
| service:10.129.9.116:22/tcp | privesc_lead | info | file capabilities (getcap): /snap/core20/1891/usr/bin/ping cap_net_raw=ep
/usr/bin/mtr-packet cap_net_raw=ep
/usr/bin/ping cap_net_raw=ep
/usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-ptp-helper cap_net_bind_service,cap_net_admin=ep |
| service:10.129.9.116:22/tcp | privesc_lead | info | world-writable directories: /snap/core20/1891/run/lock
/snap/core20/1891/tmp
/snap/core20/1891/var/tmp
/run/screen
/run/lock
/var/lib/php/sessions
/var/tmp
/var/crash
/tmp
/tmp/.font-unix
/tmp/.XIM-unix
/tmp/.Test-unix
/tmp/.ICE-unix
/tmp/.X11-unix
/dev/mqueue
/dev/shm |
| service:10.129.9.116:22/tcp | privesc_lead | info | scheduled jobs (cron): # /etc/crontab: system-wide crontab
# Unlike any other crontab you don't have to run the `crontab'
# command to install the new version when you edit this file
# and files in /etc/cron.d. These files also have username fields,
# that none of the other crontabs |
| service:10.129.9.116:22/tcp | privesc_lead | info | running processes: USER         PID CMD
root           1 /sbin/init
root           2 [kthreadd]
root           3 [rcu_gp]
root           4 [rcu_par_gp]
root           5 [netns]
root           7 [kworker/0:0H-events_highpri]
root           9 [kworker/0:1H-kblockd]
root          1 |
| service:10.129.9.116:22/tcp | privesc_lead | info | permissions on sensitive files (passwd/shadow): -rw-r--r-- 1 root root   1975 Jun  6  2023 /etc/passwd
-rw-r----- 1 root shadow 1173 Jun  6  2023 /etc/shadow |
| service:10.129.9.116:22/tcp | privesc_lead | info | container / docker hints: 0::/init.scope |
| service:10.129.9.116:22/tcp | privesc_lead | info | local mail / notes (possible hint): total 12
drwxrwsr-x  2 root  mail  4096 Jun  2  2023 .
drwxr-xr-x 14 root  root  4096 Jun  6  2023 ..
-rw-r--r--  1 admin admin  540 Jun  2  2023 admin
From: ch4p <ch4p@2million.htb>
To: admin <admin@2million.htb>
Cc: g0blin <g0blin@2million.htb>
Subject: Urge |
| service:10.129.9.116:22/tcp | local_users | info | local accounts: root, sync, www-data, admin |
| service:10.129.9.116:22/tcp | local_service | info | local listeners: State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess
LISTEN 0      128          0.0.0.0:22         0.0.0.0:*          
LISTEN 0      80         127.0.0.1:3306       0.0.0.0:*          
LISTEN 0      1024       127.0.0.1:11211      0.0.0.0:*        |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.9.116:80/api/v1/user/register -> 302 | len 0 | type text/html | redirect /login | SENT POST content-type=application/x-www-form-urlencoded fields=['code', 'username', 'email', 'password', 'password_confirmation'] |
| service:2million.htb:80/tcp | auth_success | info | POST http://10.129.9.116:80/api/v1/user/register -> 302: looks SUCCESSFUL (registration). Account created — now LOG IN with the credentials you submitted. |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.9.116:80/api/v1/user/login -> 302 | len 0 | type text/html | redirect /login?error=User+not+found | SENT POST content-type=application/x-www-form-urlencoded fields=['email', 'password', 'remember'] |
| service:2million.htb:80/tcp | action_negotiation | info | POST http://10.129.9.116:80/api/v1/user/login REJECTED — redirected with error "User not found". Not a success: fix what it names and retry the SAME request. Missing/empty-field errors usually mean the body was not parsed — send it url-encoded (the form's type), not JSON. |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.9.116:80/api/v1/invite/verify -> 200 | len 67 | type application/json | SENT POST content-type=application/x-www-form-urlencoded fields=['code'] || body: {"0":400,"success":0,"error":{"message":"Invite code is invalid!"}} |
| service:2million.htb:80/tcp | action_negotiation | info | POST http://10.129.9.116:80/api/v1/invite/verify rejected with corrective feedback: "Invite code is invalid!". The server accepted the request shape but wants the payload adjusted — change exactly what the message names and retry this route. |
| service:10.129.9.116:22/tcp | foothold | info | Execution foothold on 10.129.9.116 as the current user via ssh. Commands run here. Enumerate the host for ALL escalation paths with local_enum (sudo, SUID, cron, writable files, capabilities, kernel, credentials), then act on the one that fits with host_exec. |
| service:10.129.9.116:22/tcp | command_result | info | [ssh exit=0] $ cat /var/mail/admin || From: ch4p <ch4p@2million.htb>
To: admin <admin@2million.htb>
Cc: g0blin <g0blin@2million.htb>
Subject: Urgent: Patch System OS
Date: Tue, 1 June 2023 10:45:22 -0700
Message-ID: <9876543210@2million.htb>
X-Mailer: ThunderMail Pro 5.2

Hey admin,

I'm know you're working as fast as you can to do the DB migration. While we're partially down, can you also upgrade the OS on our web host? There have been a few serious Linux kernel CVEs already this year. That one in OverlayFS / FUSE looks nasty. We can't get popped by that.

HTB Godfather
 |
| service:2million.htb:80/tcp | wapiti_content_security_policy_configuration | low | Content Security Policy Configuration: CSP is not set for URL: http://10.129.9.116/ at / |
| service:2million.htb:80/tcp | wapiti_clickjacking_protection | low | Clickjacking Protection: X-Frame-Options is not set at / |
| service:2million.htb:80/tcp | wapiti_mime_type_confusion | low | MIME Type Confusion: X-Content-Type-Options is not set at / |
| service:2million.htb:80/tcp | wapiti_unencrypted_channels | low | Unencrypted Channels: No HTTPS redirection for this host. All HTTP requests are served in clear text. at / |
| service:2million.htb:80/tcp | http_response | info | browser act -> http://2million.htb/login?error=User+not+found [200] | steps: fill, fill, submit || rendered: Login
Type your credentials below.
User not found
E-Mail
Password
Remember me
Login
If you don't remember your password click here. |
| service:2million.htb:80/tcp | session_state | info | browser session cookies: ['PHPSESSID'] |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/login?error=User+not+found: http://2million.htb/login |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/login?error=User+not+found: http://2million.htb/js/htb-frontend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/login?error=User+not+found: http://2million.htb/css/pe-icons/Pe-icon-7-stroke.woff?d7yf1v |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/login?error=User+not+found: http://2million.htb/assets/particles.json |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/login?error=User+not+found: http://2million.htb/assets/particlesinline.json |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/login?error=User+not+found: http://2million.htb/api/v1/user/login |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/login?error=User+not+found: http://2million.htb/fonts/fontawesome-webfont.woff2?v=4.7.0 |

## Impact
- Access on 10.129.9.116 (user) via None
- Credential `cred1` (harvested) from local_enum (env / .env file)
- Credential `cred2` (harvested) from local_enum (env / .env file)

## Opportunities (unpursued)
- Pending: 31 · unique: 31 · duplicates dropped: 94

## Remediation (suggested)
- **service:10.129.9.116:80/tcp** — Reduce the exposure behind 'service_fingerprint' on service:10.129.9.116:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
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
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'login_form' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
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
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'dead_end' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'encoded_data' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'access_controlled' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'decoded_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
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
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'foothold' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'command_result' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'action_result' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'session_state' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'encoded_data' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:2million.htb** — Reduce the exposure behind 'decoded_content' on host:2million.htb; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:2million.htb** — Reduce the exposure behind 'web_endpoint' on host:2million.htb; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'action_result' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'encoded_data' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'access_controlled' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'decoded_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'decoded_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'harvested_credential' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'harvested_credential' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'privesc_lead' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'privesc_lead' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'privesc_lead' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'privesc_lead' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'privesc_lead' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'privesc_lead' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'privesc_lead' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'privesc_lead' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'privesc_lead' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'privesc_lead' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'privesc_lead' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'privesc_lead' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'local_users' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'local_service' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'auth_success' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'action_negotiation' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'action_negotiation' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'foothold' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.9.116:22/tcp** — Reduce the exposure behind 'command_result' on service:10.129.9.116:22/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_content_security_policy_configuration' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_clickjacking_protection' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_mime_type_confusion' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_unencrypted_channels' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'session_state' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_

## Decision trail
- Audit events: 207 · integrity verified: True
- By event: {'orchestrator': 117, 'gateway_decision': 45, 'execution_result': 45}

## Timeline
- turn 0 [-] **start**: engagement ENG-HTB-DARKNESS
- turn 1 [recon] **proposed**: tcp_scan -> 10.129.9.116
- turn 1 [recon] **executed**: tcp_scan status=ok +facts=5 +opps=31
- turn 2 [recon] **proposed**: tcp_scan -> 2million.htb
- turn 2 [recon] **executed**: tcp_scan status=ok +facts=0 +opps=0
- turn 2 [recon] **advance**: frontier empty & all tools tried drained phase 'recon'
- turn 3 [enumeration] **proposed**: service_scan -> 10.129.9.116
- turn 3 [enumeration] **executed**: service_scan status=ok +facts=0 +opps=0
- turn 4 [enumeration] **proposed**: http_enum -> 2million.htb
- turn 4 [enumeration] **executed**: http_enum status=ok +facts=2 +opps=0
- turn 5 [enumeration] **proposed**: ffuf -> 2million.htb
- turn 5 [enumeration] **executed**: ffuf status=ok +facts=17 +opps=0
- turn 6 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 6 [enumeration] **executed**: http_fetch status=ok +facts=16 +opps=0
- turn 7 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 7 [enumeration] **executed**: http_fetch status=ok +facts=8 +opps=0
- turn 8 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 8 [enumeration] **executed**: http_fetch status=ok +facts=2 +opps=0
- turn 9 [enumeration] **proposed**: browser_fetch -> 2million.htb
- turn 9 [enumeration] **executed**: browser_fetch status=ok +facts=14 +opps=0
- turn 10 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 10 [enumeration] **executed**: http_fetch status=ok +facts=10 +opps=0
- turn 11 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 11 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 12 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 12 [enumeration] **executed**: http_fetch status=ok +facts=10 +opps=0
- turn 13 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 13 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 14 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 14 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 15 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 15 [enumeration] **executed**: http_fetch status=ok +facts=4 +opps=0
- turn 16 [enumeration] **proposed**: service_scan -> 2million.htb
- turn 16 [enumeration] **executed**: service_scan status=ok +facts=0 +opps=0
- turn 17 [enumeration] **proposed**: transform -> 2million.htb
- turn 17 [enumeration] **executed**: transform status=ok +facts=2 +opps=0
- turn 18 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 18 [enumeration] **executed**: http_fetch status=ok +facts=10 +opps=0
- turn 19 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 19 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 20 [enumeration] **proposed**: vhost_fuzz -> 2million.htb
- turn 20 [enumeration] **executed**: vhost_fuzz status=ok +facts=0 +opps=0
- turn 21 [enumeration] **proposed**: katana -> 2million.htb
- turn 21 [enumeration] **executed**: katana status=ok +facts=26 +opps=0
- turn 22 [enumeration] **proposed**: http_enum -> 10.129.9.116
- turn 22 [enumeration] **executed**: http_enum status=ok +facts=0 +opps=0
- turn 23 [enumeration] **proposed**: arjun -> 2million.htb
- turn 23 [enumeration] **executed**: arjun status=ok +facts=0 +opps=0
- turn 24 [enumeration] **proposed**: transform -> 2million.htb
- turn 24 [enumeration] **executed**: transform skipped: identical action already run this engagement (no re-scan)
- turn 25 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 25 [enumeration] **executed**: http_fetch status=ok +facts=2 +opps=0
- turn 26 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 26 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 27 [enumeration] **proposed**: service_scan -> 10.129.9.116
- turn 27 [enumeration] **executed**: service_scan status=ok +facts=0 +opps=0
- turn 28 [enumeration] **proposed**: browser_fetch -> 2million.htb
- turn 28 [enumeration] **executed**: browser_fetch status=ok +facts=12 +opps=0
- turn 29 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 29 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 30 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 30 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 30 [enumeration] **advance**: attack chain stalled 12 turns (breadth only, no advance) drained phase 'enumeration'
- turn 31 [exploit] **proposed**: host_exec -> 10.129.9.116
- turn 31 [exploit] **executed**: host_exec status=ok +facts=6 +opps=0
- turn 32 [exploit] **proposed**: http_request -> 2million.htb
- turn 32 [exploit] **executed**: http_request status=ok +facts=8 +opps=0
- turn 33 [exploit] **proposed**: transform -> 2million.htb
- turn 33 [exploit] **executed**: transform status=ok +facts=4 +opps=0
- turn 34 [exploit] **proposed**: http_request -> 2million.htb
- turn 34 [exploit] **executed**: http_request status=ok +facts=6 +opps=0
- turn 35 [exploit] **proposed**: http_request -> 2million.htb
- turn 35 [exploit] **executed**: http_request status=ok +facts=4 +opps=0
- turn 36 [exploit] **proposed**: transform -> 2million.htb
- turn 36 [exploit] **executed**: transform status=ok +facts=4 +opps=0
- turn 37 [exploit] **proposed**: http_request -> 2million.htb
- turn 37 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 38 [exploit] **proposed**: local_enum -> 10.129.9.116
- turn 38 [exploit] **executed**: local_enum status=ok +facts=32 +opps=0
- turn 39 [exploit] **proposed**: http_request -> 2million.htb
- turn 39 [exploit] **executed**: http_request status=ok +facts=0 +opps=0
- turn 40 [exploit] **proposed**: http_request -> 2million.htb
- turn 40 [exploit] **executed**: http_request status=ok +facts=4 +opps=0
- turn 41 [exploit] **proposed**: http_request -> 2million.htb
- turn 41 [exploit] **executed**: http_request status=ok +facts=4 +opps=0
- turn 42 [exploit] **proposed**: http_request -> 2million.htb
- turn 42 [exploit] **executed**: http_request status=ok +facts=4 +opps=0
- turn 43 [exploit] **proposed**: http_request -> 2million.htb
- turn 43 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 44 [exploit] **proposed**: http_request -> 2million.htb
- turn 44 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 45 [exploit] **proposed**: host_exec -> 10.129.9.116
- turn 45 [exploit] **executed**: host_exec status=ok +facts=4 +opps=0
- turn 46 [exploit] **proposed**: http_request -> 2million.htb
- turn 46 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 47 [exploit] **proposed**: wapiti -> 2million.htb
- turn 47 [exploit] **executed**: wapiti status=ok +facts=8 +opps=0
- turn 48 [exploit] **proposed**: browser_action -> 2million.htb
- turn 48 [exploit] **executed**: browser_action status=ok +facts=18 +opps=0
- turn 49 [exploit] **proposed**: http_request -> 2million.htb
- turn 49 [exploit] **executed**: http_request status=ok +facts=0 +opps=0
- turn 50 [exploit] **proposed**: http_request -> 2million.htb
- turn 50 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 51 [exploit] **proposed**: http_request -> 2million.htb
- turn 51 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 52 [exploit] **proposed**: http_request -> 2million.htb
- turn 52 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 53 [exploit] **proposed**: http_request -> 2million.htb
- turn 53 [exploit] **executed**: http_request status=ok +facts=0 +opps=0
- turn 54 [exploit] **proposed**: http_request -> 2million.htb
- turn 54 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 55 [exploit] **proposed**: http_request -> 2million.htb
- turn 55 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 56 [exploit] **proposed**: http_request -> 2million.htb
- turn 56 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 56 [exploit] **advance**: too many non-executing turns (6) drained phase 'exploit'
- turn 56 [done] **stop**: all permitted phases drained (model surfaced no new reachable action); 31 opportunity(ies) left unpursued

---
_Generated by the CAPIS reporting component._

## LLM analysis of findings

## Findings analysis

### Attack-surface summary

The collected network inventory shows two externally observed TCP services on **10.129.9.116**: SSH on **22/tcp** and HTTP on **80/tcp**. **2million.htb:80** appears to be the same web service addressed by hostname, not a separate host or service. The inventory does not establish that other ports are externally reachable.

Local enumeration from the reported SSH session also found listeners on **127.0.0.1:3306** and **127.0.0.1:11211**. These appear bound to loopback in the collected output; their external reachability is not established.

### 10.129.9.116:22/tcp — OpenSSH 8.9p1 Ubuntu 3ubuntu0.1

- **Exposure and authentication:** SSH is listening on all IPv4 interfaces (`0.0.0.0:22`). The collection reports an authenticated session as `admin`; it does not establish whether authentication used a default, weak, or reused password, nor does it provide SSH configuration details.
- **Host and patch context:** Local enumeration reports Ubuntu 22.04.2 and kernel `5.15.70-051570-generic`. It also reports `sudo` 1.9.9. These versions are useful for patch-status review, but the collected facts alone do not prove a vulnerability. An internal mail note mentions concern about OverlayFS/FUSE-related kernel issues; that note is not evidence that the host is exploitable.
- **Credential handling:** Enumeration found `PWD` and `DB_PASSWORD` variables in an environment or `.env` context. Their values are not included here. This indicates a potential secret-storage and credential-reuse risk; the collection does not establish whether either value is active or reused.
- **Next non-intrusive checks:** Review SSH configuration and authentication logs for permitted methods, password/root-login policy, and recent access. Verify the installed OS, kernel, OpenSSH, and sudo package revisions against the organization’s patch baseline. Review the source, ownership, permissions, and necessity of the environment-file secrets; assess credential reuse through approved administrative records rather than guessing or spraying credentials.

### 10.129.9.116:80/tcp — nginx / HTTP application

- **Exposure and transport:** The web application is reachable over HTTP. A scanner reported no HTTPS redirection at `/`; login and registration forms and API requests are therefore at risk of being transmitted without TLS protection. The collected data does not establish whether an HTTPS service exists elsewhere.
- **Application surface:** The site exposes login, registration, invite, and logout pages. Publicly referenced API routes include `/api/v1/user/login`, `/api/v1/user/register`, and invite-verification and invite-generation routes. The invite page’s JavaScript describes an invite-code workflow. An unauthenticated POST to the generation route returned an encoded code; the response itself does not establish that the code or workflow is secure.
- **Registration and authentication observations:** A registration POST returned a redirect to `/login`, which the collection marked as appearing successful; account creation was not independently confirmed. A subsequent login attempt received a “User not found” response. That single response is insufficient to establish account enumeration, credential weakness, or a working login. The `/api` path returned **401**, indicating access control at that path; the authenticated API surface has not been enumerated.
- **Headers:** The web scan reported no CSP, `X-Frame-Options`, or `X-Content-Type-Options` at `/`. These are hardening gaps to verify across relevant pages and responses; the findings do not by themselves demonstrate an exploitable client-side issue.
- **Next non-intrusive checks:** Confirm whether HTTPS is available and whether HTTP redirects to it; inspect TLS and cookie protections if so. Review response headers on login, registration, and authenticated pages. With an approved test account, document the API routes and authorization behavior, including the `/api` 401 response and the invite workflow. Confirm whether registration actually creates an account and compare login responses for known test-account and invalid-account cases without conducting bulk guessing.

### 10.129.9.116:3306/tcp and 10.129.9.116:11211/tcp — local listeners

- Local socket output reports MySQL on **127.0.0.1:3306** and Memcached on **127.0.0.1:11211**. The reported bind addresses suggest loopback-only listening, but the collected evidence does not verify firewall behavior or all network namespaces.
- A database password variable was found during local enumeration, but the relationship between that secret and the MySQL listener, and whether the credential is active, were not established.
- **Next non-intrusive checks:** Verify bind addresses and network/firewall policy from host configuration. Review database and cache authentication, access-control, and exposure settings through approved administrative inspection. Confirm whether the discovered secret is required and appropriately protected.

### Assessment limits

The data provides useful application and host leads but does not include SSH configuration, authenticated API results, a confirmed account-creation outcome, or external verification of the local listeners. No default or weak credentials, specific exploitable software flaw, or successful web login are established by the collected facts.
