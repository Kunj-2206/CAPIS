# Exploration Report — ENG-HTB-DARKNESS

- **Outcome:** exploration_done — all permitted phases drained (model surfaced no new reachable action); 29 opportunity(ies) left unpursued
- **Turns:** 144 · **Final phase:** done
- **Coverage (diagnostic):** 100% — _DIAGNOSTIC ONLY — an estimate of the surface explored, not a guarantee that the target is fully assessed._

## Discovered state
- Hosts: 2
- Services: 3
- Identities: 0
- Credentials: 0
- Accesses: 1
- Findings: 242

## Budget
- Actions: 124 / 200
- Exploit actions: 25 / 30
- Time: 91.309 / 180 min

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
| service:2million.htb:80/tcp | web_content | info | [html 405]  |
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
| service:2million.htb:80/tcp | login_form | info | POST /api/v1/user/register fields=['code', 'username', 'email', 'password', 'password_confirmation'] |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/register: /api/v1/user/register |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/register: /js/htb-frontend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/register: /js/inviteapi.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/register: https://www.hackthebox.eu |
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
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/login: /api/v1/user/login |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/login: /js/htb-frontend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/login: https://www.hackthebox.eu |
| service:2million.htb:80/tcp | web_content | info | [html 302]  |
| service:2million.htb:80/tcp | web_content | info | [javascript 200] interesting: function hexToRgb(t){t=t.replace(/^#?([a-f\d])([a-f\d])([a-f\d])$/i,function(t,e,n,i){return e+e+n+n+i+i});var e=/^#?([a-f\d]{2})([a-f\d]{2})([a-f\d]{2})$/i.exec(t);return e?{r:parseInt(e[1],16),g:par | ;return t}),lt:a(function(t,e,n){for(var i=0>n?n+e:n;--i>=0;)t.push(i);return t}),gt:a(function(t,e,n){for(var i=0>n?n+e:n;++i<e;)t.push(i);return t})}},x.pseudos.nth=x.pseudos.eq;for(y in{radio:!0,ch | ot.fx.tick=function(){var t,e=0,n=ot.timers;for(Zt=ot.now();e<n.length;e++)(t=n[e])()||n[e]!==t||n.splice(e--,1);n.length||ot.fx.stop(),Zt=void 0},ot.fx.timer=function(t){ot.timers.push(t),t()?ot.fx.s || body: function hexToRgb(t){t=t.replace(/^#?([a-f\d])([a-f\d])([a-f\d])$/i,function(t,e,n,i){return e+e+n+n+i+i});var e=/^#?([a-f\d]{2})([a-f\d]{2})([a-f\d]{2})$/i.exec(t);return e?{r:parseInt(e[1],16),g:parseInt(e[2],16),b:parseInt(e[3],16)}:null}function clamp(t,e,n){return Math.min(Math.max(t,e),n)}function isInArray(t,e){return e.indexOf(t)>-1}if(function(t,e){"object"==typeof module&&"object"==typeof module.exports?module.exports=t.document?e(t,!0):function(t){if(!t.document)throw new Error("jQuery requires a window with a document");return e(t)}:e(t)}("undefined"!=typeof window?window:this,function(t,e){function n(t){var e=!!t&&"length"in t&&t.length,n=ot.type(t);return"function"!==n&&!ot.isWindow(t)&&("array"===n||0===e||"number"==typeof e&&e>0&&e-1 in t)}function i(t,e,n){if(ot.isFunction(e))return ot.grep(t,function(t,i){return!!e.call(t,i,t)!==n});if(e.nodeType)return ot.grep(t,function(t){return t===e!==n});if("string"==typeof e){if(dt.test(e))return ot.filter(e,t,n);e=ot.filter(e,t)}return ot.grep(t,function(t){return Z.call(e,t)>-1!==n})}function r(t,e){for(;(t=t[e])&&1!==t.nodeType;);return t}function o(t){var e={};return ot.each(t.match(gt)||[],function(t,n){e[n]=!0}),e}function s(){Q.removeEventListener("DOMContentLoaded",s),t.removeEventListener("load",s),ot.ready()}function a(){this.expando=ot.expando+a.uid++}function l(t |
| service:2million.htb:80/tcp | encoded_data | info | value=getElementsByTagName || opaque base64/hex-looking blob. DECODE this with the transform tool (arguments.data = its @ref from assets_you_hold, or this exact value, op=auto), then act on the result. A path inside encoded data is NOT a real endpoint until decoded. |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /1e3 |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /assets/particles.json |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/js/htb-frontend.min.js: /assets/particlesinline.json |
| service:2million.htb:80/tcp | web_content | info | [html 401]  |
| service:2million.htb:80/tcp | access_controlled | info | http://10.129.4.185:80/api -> 401: access-controlled (requires authentication). Once you hold a session, re-request or re-fuzz this endpoint authenticated. |
| service:2million.htb:80/tcp | web_content | info | [rendered 200] title: Hack The Box :: Penetration Testing Labs || rendered: Skip to main content
[ about ]
[ FAQ ]
[ join ]
[ commercial ]
[ labs ]
[ hall of fame ]
[ login ]


Hack The Box :: Penetration Testing Labs


[ about ]



Penetration testing labs

Hack The Box is an online platform allowing you to test your penetration testing skills and exchange ideas and methodologies with other members of similar interests. It contains several challenges that are constantly updated. Some of them simulating real world scenarios and some of them leaning more towards a CTF style of challenge.

As an individual, you can complete a simple challenge to prove your skills and then create an account, allowing you to connect to our private network (HTB Labs) where several machines await for you to hack them. By hacking machines you get points that help you advance in the Hall of Fame.

[ faq ]




0x01 How do I join Hack The Box?

In order to join you should solve an entry-level challenge that is presented here. If you are unable to "hack the invite process" you will probably wont be able to do much after joining also.

0x03 I am a company, interested in private labs for my staff.

If you are interested in private labs or other custom solutions please contact us and we can arrange accordingly.

0x02 I have little to zero knowledge about information security but I do well with computers...where should I start?

You should try reading about operating systems, networks, frameworks and tools (nmap, gdb, metasploit) and security in general, HTB Forums has some tutoria |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: /login |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: /invite |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: https://forum.hackthebox.eu/ |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: https://forum.hackthebox.eu |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: https://www.hackthebox.eu/profile/2846 |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: https://www.hackthebox.eu/profile/179 |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: https://www.hackthebox.eu/profile/285 |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: https://www.hackthebox.eu/profile/128 |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: https://www.hackthebox.eu/profile/302 |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: https://www.hackthebox.eu/profile/3564 |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: https://www.facebook.com/hackthebox.eu |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: https://twitter.com/hackthebox_eu |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: https://www.linkedin.com/company/hackthebox |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: /community |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: http://2million.htb/logout |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: https://www.youtube.com/embed/CxtMMgqfXY8?rel=0&controls=0&modestbranding=1 |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: http://2million.htb/js/htb-frontpage.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: http://2million.htb/fonts/fontawesome-webfont.woff2?v=4.7.0 |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: https://platform.twitter.com/widgets.js |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: http://2million.htb/assets/particles.json |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: http://2million.htb/assets/particlesinline.json |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: http://2million.htb/api/stats/daily/owns/30 |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: http://2million.htb/api/stats/global |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: http://2million.htb/404 |
| service:2million.htb:80/tcp | web_content | info | [html 200] title: Hack The Box :: Penetration Testing Labs || comments: Core CSS | Navigation | Brand and toggle get grouped for better mobile display | Collect the nav links, forms, and other content for toggling | /.navbar-collapse || interesting: <a href="/login">[ login ]</a> | <p>In order to join you should solve an entry-level challenge that is presented <a href="/invite">here</a>. If you are unable to "hack the invite process" you will probably wont be able to do much aft | <p class="text-center">If you believe you have what it takes to proceed, click the button below and try to hack the invite process!</p> | <a href="/invite" class="btn btn-lg btn-outline"> | <span class="flag flag-gr"></span> | <span class="flag flag-it"></span> | <span class="flag flag-gr"></span> | <span class="flag flag-it"></span> || body: <!DOCTYPE html>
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
    <link href="/css/htb-frontpage.css" rel="stylesheet">
</head>

<body id="page-top" class="index">
<div id="skipnav"><a href="#maincontent">Skip to main content</a></div>

<!-- Navigation -->
<nav id="mainNav" class="navbar navbar-default navbar-fixed-top navbar-custom">
    <div class="container">
        <!-- Brand and toggle get grouped for better mobile display -->
        <div class="na |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: /.container-fluid |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: /.navbar-collapse |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: /community |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: /invite |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: /js/htb-frontpage.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: /login |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: https://forum.hackthebox.eu |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: https://forum.hackthebox.eu/ |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: https://twitter.com/hackthebox_eu |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: https://www.facebook.com/hackthebox.eu |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: https://www.hackthebox.eu |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: https://www.hackthebox.eu/profile/128 |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: https://www.hackthebox.eu/profile/179 |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: https://www.hackthebox.eu/profile/2846 |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: https://www.hackthebox.eu/profile/285 |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: https://www.hackthebox.eu/profile/302 |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: https://www.hackthebox.eu/profile/3564 |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: https://www.linkedin.com/company/hackthebox |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/: https://www.youtube.com/embed/CxtMMgqfXY8?rel=0&amp;controls=0&amp;modestbranding=1 |
| service:2million.htb:80/tcp | web_path | info | gobuster: register (Status 200, Size 4527) |
| service:2million.htb:80/tcp | web_path | info | gobuster: login (Status 200, Size 3704) |
| service:2million.htb:80/tcp | web_path | info | gobuster: api (Status 401, Size 0) |
| service:2million.htb:80/tcp | access_controlled | info | gobuster api -> 401: access-controlled (requires authentication). Once you hold a session, re-request or re-fuzz this endpoint authenticated. |
| service:2million.htb:80/tcp | web_path | info | gobuster: 404 (Status 200, Size 1674) |
| service:2million.htb:80/tcp | web_path | info | gobuster: Database.php (Status 200, Size 0) |
| service:2million.htb:80/tcp | web_path | info | gobuster: invite (Status 200, Size 3859) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80 (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/login (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/invite (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/api/v1/invite/verify (Status 405) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/js/inviteapi.min.js (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/js/htb-frontend.min.js (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/css/htb-frontpage.css (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/js/htb-frontpage.min.js (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/css/htb-frontend.css (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://2million.htb/404 |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/assets/particlesinline.json (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/assets/particles.json (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://10.129.4.185:80/js/tooltip.js (Status 200) |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://2million.htb/ |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://2million.htb/css/htb-frontend.css |
| service:2million.htb:80/tcp | web_endpoint | info | katana: http://2million.htb/js/htb-frontend.min.js |
| service:2million.htb:80/tcp | decoded_content | info | value=nlaLsltluazIfAhnUhtl | via auto->rot7 |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.4.185:80/api/v1/invite/how/to/generate -> 200 | type application/json | SENT POST content-type=none || body: {"0":200,"success":1,"data":{"data":"Va beqre gb trarengr gur vaivgr pbqr, znxr n CBFG erdhrfg gb \/ncv\/i1\/vaivgr\/trarengr","enctype":"ROT13"},"hint":"Data is encrypted ... We should probbably check the encryption type in order to decrypt it..."} |
| service:2million.htb:80/tcp | session_state | info | session cookies: ['PHPSESSID']; set this call: [] |
| service:2million.htb:80/tcp | encoded_data | info | value=Va beqre gb trarengr gur vaivgr pbqr, znxr n CBFG erdhrfg gb /ncv/i1/vaivgr/trarengr || response declares enctype='ROT13'. DECODE this with the transform tool (arguments.data = its @ref from assets_you_hold, or this exact value, op=rot13), then act on the result. A path inside encoded data is NOT a real endpoint until decoded. |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.4.185:80/api/v1/invite/generate -> 200 | type application/json | SENT POST content-type=application/json body_bytes=2 || body: {"0":200,"success":1,"data":{"code":"VlJCV00tMVQ3TVYtVkJIMzQtU0JGNEk=","format":"encoded"}} |
| service:2million.htb:80/tcp | encoded_data | info | value=VlJCV00tMVQ3TVYtVkJIMzQtU0JGNEk= || response declares format='encoded'. DECODE this with the transform tool (arguments.data = its @ref from assets_you_hold, or this exact value, op=auto), then act on the result. A path inside encoded data is NOT a real endpoint until decoded. |
| host:10.129.4.185 | decoded_content | info | value=VRBWM-1T7MV-VBH34-SBF4I | via auto->base64 |
| host:10.129.4.185 | decoded_content | info | value=TjHAT00rKTO3RTWrTiHGKxOrS0HELCi= | via auto->rot24 |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.4.185:80/api/v1/user/register -> 302 | type text/html | redirect /login | SENT POST content-type=application/x-www-form-urlencoded fields=['code', 'username', 'email', 'password', 'password_confirmation'] |
| service:2million.htb:80/tcp | auth_success | info | POST http://10.129.4.185:80/api/v1/user/register -> 302: looks SUCCESSFUL (registration). Account created — now LOG IN with the credentials you submitted. |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.4.185:80/api/v1/user/login -> 302 | type text/html | redirect /home | SENT POST content-type=application/x-www-form-urlencoded fields=['email', 'password'] |
| service:2million.htb:80/tcp | auth_success | info | POST http://10.129.4.185:80/api/v1/user/login -> 302: looks SUCCESSFUL (login). Authenticated session established — reuse it. |
| service:2million.htb:80/tcp | breakthrough | info | Authenticated session established. This is a breakthrough: re-examine the application authenticated — access-controlled endpoints and the path space may now reveal data they did not before. |
| service:2million.htb:80/tcp | web_content | info | [json 200] body: {"\/api\/v1":"Version 1 of the API"} |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/api: /api |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/api: /v1 |
| service:2million.htb:80/tcp | http_response | info | GET http://10.129.4.185:80/api -> 200 | type application/json | SENT GET content-type=none || body: {"\/api\/v1":"Version 1 of the API"} |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in GET http://10.129.4.185:80/api response: /api |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in GET http://10.129.4.185:80/api response: /v1 |
| service:2million.htb:80/tcp | web_content | info | [json 200] interesting: {"v1":{"user":{"GET":{"\/api\/v1":"Route List","\/api\/v1\/invite\/how\/to\/generate":"Instructions on invite code generation","\/api\/v1\/invite\/generate":"Generate invite code","\/api\/v1\/invite\/ || body: {"v1":{"user":{"GET":{"\/api\/v1":"Route List","\/api\/v1\/invite\/how\/to\/generate":"Instructions on invite code generation","\/api\/v1\/invite\/generate":"Generate invite code","\/api\/v1\/invite\/verify":"Verify invite code","\/api\/v1\/user\/auth":"Check if user is authenticated","\/api\/v1\/user\/vpn\/generate":"Generate a new VPN configuration","\/api\/v1\/user\/vpn\/regenerate":"Regenerate VPN configuration","\/api\/v1\/user\/vpn\/download":"Download OVPN file"},"POST":{"\/api\/v1\/user\/register":"Register a new user","\/api\/v1\/user\/login":"Login with existing user"}},"admin":{"GET":{"\/api\/v1\/admin\/auth":"Check if user is admin"},"POST":{"\/api\/v1\/admin\/vpn\/generate":"Generate VPN for specific user"},"PUT":{"\/api\/v1\/admin\/settings\/update":"Update user settings"}}}} |
| service:2million.htb:80/tcp | api_route | info | GET /api/v1 — Route List [read route] |
| service:2million.htb:80/tcp | api_route | info | GET /api/v1/invite/how/to/generate — Instructions on invite code generation [read route] |
| service:2million.htb:80/tcp | api_route | info | GET /api/v1/invite/generate — Generate invite code [read route] |
| service:2million.htb:80/tcp | api_route | info | GET /api/v1/invite/verify — Verify invite code [read route] |
| service:2million.htb:80/tcp | api_route | info | GET /api/v1/user/auth — Check if user is authenticated [read route] |
| service:2million.htb:80/tcp | api_route | info | GET /api/v1/user/vpn/generate — Generate a new VPN configuration [read route] |
| service:2million.htb:80/tcp | api_route | info | GET /api/v1/user/vpn/regenerate — Regenerate VPN configuration [read route] |
| service:2million.htb:80/tcp | api_route | info | GET /api/v1/user/vpn/download — Download OVPN file [read route] |
| service:2million.htb:80/tcp | api_route | info | POST /api/v1/user/register — Register a new user [action route] |
| service:2million.htb:80/tcp | api_route | info | POST /api/v1/user/login — Login with existing user [action route] |
| service:2million.htb:80/tcp | api_route | info | GET /api/v1/admin/auth — Check if user is admin [read route] |
| service:2million.htb:80/tcp | api_route | info | POST /api/v1/admin/vpn/generate — Generate VPN for specific user [action route] |
| service:2million.htb:80/tcp | api_route | info | PUT /api/v1/admin/settings/update — Update user settings [action route] |
| service:2million.htb:80/tcp | http_response | info | GET http://10.129.4.185:80/api/v1/user/auth -> 200 | type application/json | SENT GET content-type=none || body: {"loggedin":true,"username":"capis_1cd3df81","is_admin":0} |
| service:2million.htb:80/tcp | http_response | info | GET http://10.129.4.185:80/api/v1/user/vpn/generate -> 200 | type application/octet-stream | SENT GET content-type=none || body: client
dev tun
proto udp
remote edge-eu-free-1.2million.htb 1337
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
comp-lzo
verb 3
data-ciphers-fallback AES-128-CBC
data-ciphers AES-256-CBC:AES-256-CFB:AES-256-CFB1:AES-256-CFB8:AES-256-OFB:AES-256-GCM
tls-cipher "DEFAULT:@SECLEVEL=0"
auth SHA256
key-direction 1
<ca>
-----BEGIN CERTIFICATE-----
MIIGADCCA+igAwIBAgIUQxzHkNyCAfHzUuoJgKZwCwVNjgIwDQYJKoZIhvcNAQEL
BQAwgYgxCzAJBgNVBAYTAlVLMQ8wDQYDVQQIDAZMb25kb24xDzANBgNVBAcMBkxv
bmRvbjETMBEGA1UECgwKSGFja1RoZUJveDEMMAoGA1UECwwDVlBOMREwDwYDVQQD
DAgybWlsbGlvbjEhMB8GCSqGSIb3DQEJARYSaW5mb0BoYWNrdGhlYm94LmV1MB4X
DTIzMDUyNjE1MDIzM1oXDTIzMDYyNTE1MDIzM1owgYgxCzAJBgNVBAYTAlVLMQ8w
DQYDVQQIDAZMb25kb24xDzANBgNVBAcMBkxvbmRvbjETMBEGA1UECgwKSGFja1Ro
ZUJveDEMMAoGA1UECwwDVlBOMREwDwYDVQQDDAgybWlsbGlvbjEhMB8GCSqGSIb3
DQEJARYSaW5mb0BoYWNrdGhlYm94LmV1MIICIjANBgkqhkiG9w0BAQEFAAOCAg8A
MIICCgKCAgEAubFCgYwD7v+eog2KetlST8UGSjt45tKzn9HmQRJeuPYwuuGvDwKS
JknVtkjFRz8RyXcXZrT4TBGOj5MXefnrFyamLU3hJJySY/zHk5LASoP0Q0cWUX5F
GFjD/RnehHXTcRMESu0M8N5R6GXWFMSl/OiaNAvuyjezO34nABXQYsqDZNC/Kx10
XJ4SQREtYcorAxVvC039vOBNBSzAquQopBaCy9X/eH9QUcfPqE8wyjvOvyrRH0Mi
BXJtZxP35WcsW3gmdsYhvqILPBVfaEZSp0Jl97YN0ea8EExy |
| service:2million.htb:80/tcp | encoded_data | info | value=MIIGADCCA+igAwIBAgIUQxzHkNyCAfHzUuoJgKZwCwVNjgIwDQYJKoZIhvcNAQEL || opaque base64/hex-looking blob. DECODE this with the transform tool (arguments.data = its @ref from assets_you_hold, or this exact value, op=auto), then act on the result. A path inside encoded data is NOT a real endpoint until decoded. |
| service:2million.htb:80/tcp | encoded_data | info | value=BQAwgYgxCzAJBgNVBAYTAlVLMQ8wDQYDVQQIDAZMb25kb24xDzANBgNVBAcMBkxv || opaque base64/hex-looking blob. DECODE this with the transform tool (arguments.data = its @ref from assets_you_hold, or this exact value, op=auto), then act on the result. A path inside encoded data is NOT a real endpoint until decoded. |
| service:2million.htb:80/tcp | http_response | info | GET http://10.129.4.185:80/api/v1/user/vpn/regenerate -> 200 | type application/octet-stream | SENT GET content-type=none || body: client
dev tun
proto udp
remote edge-eu-free-1.2million.htb 1337
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
comp-lzo
verb 3
data-ciphers-fallback AES-128-CBC
data-ciphers AES-256-CBC:AES-256-CFB:AES-256-CFB1:AES-256-CFB8:AES-256-OFB:AES-256-GCM
tls-cipher "DEFAULT:@SECLEVEL=0"
auth SHA256
key-direction 1
<ca>
-----BEGIN CERTIFICATE-----
MIIGADCCA+igAwIBAgIUQxzHkNyCAfHzUuoJgKZwCwVNjgIwDQYJKoZIhvcNAQEL
BQAwgYgxCzAJBgNVBAYTAlVLMQ8wDQYDVQQIDAZMb25kb24xDzANBgNVBAcMBkxv
bmRvbjETMBEGA1UECgwKSGFja1RoZUJveDEMMAoGA1UECwwDVlBOMREwDwYDVQQD
DAgybWlsbGlvbjEhMB8GCSqGSIb3DQEJARYSaW5mb0BoYWNrdGhlYm94LmV1MB4X
DTIzMDUyNjE1MDIzM1oXDTIzMDYyNTE1MDIzM1owgYgxCzAJBgNVBAYTAlVLMQ8w
DQYDVQQIDAZMb25kb24xDzANBgNVBAcMBkxvbmRvbjETMBEGA1UECgwKSGFja1Ro
ZUJveDEMMAoGA1UECwwDVlBOMREwDwYDVQQDDAgybWlsbGlvbjEhMB8GCSqGSIb3
DQEJARYSaW5mb0BoYWNrdGhlYm94LmV1MIICIjANBgkqhkiG9w0BAQEFAAOCAg8A
MIICCgKCAgEAubFCgYwD7v+eog2KetlST8UGSjt45tKzn9HmQRJeuPYwuuGvDwKS
JknVtkjFRz8RyXcXZrT4TBGOj5MXefnrFyamLU3hJJySY/zHk5LASoP0Q0cWUX5F
GFjD/RnehHXTcRMESu0M8N5R6GXWFMSl/OiaNAvuyjezO34nABXQYsqDZNC/Kx10
XJ4SQREtYcorAxVvC039vOBNBSzAquQopBaCy9X/eH9QUcfPqE8wyjvOvyrRH0Mi
BXJtZxP35WcsW3gmdsYhvqILPBVfaEZSp0Jl97YN0ea8EExy |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.4.185:80/api/v1/invite/verify -> 200 | type application/json | SENT POST content-type=application/json fields=['code'] || body: {"0":400,"success":0,"error":{"message":"Missing parameter: code"}} |
| service:2million.htb:80/tcp | wapiti_content_security_policy_configuration | low | Content Security Policy Configuration: CSP is not set for URL: http://10.129.4.185/ at / |
| service:2million.htb:80/tcp | wapiti_clickjacking_protection | low | Clickjacking Protection: X-Frame-Options is not set at / |
| service:2million.htb:80/tcp | wapiti_mime_type_confusion | low | MIME Type Confusion: X-Content-Type-Options is not set at / |
| service:2million.htb:80/tcp | wapiti_unencrypted_channels | low | Unencrypted Channels: No HTTPS redirection for this host. All HTTP requests are served in clear text. at / |
| service:2million.htb:80/tcp | web_content | info | [html 200] title: Hack The Box :: Dashboard || comments: Page title | styles | Wrapper | Header | End header || interesting: <a href="#" class="gold-link" data-toggle="modal" data-target=""><i class="fa fa-star-o"></i> VIP slots left: <span class="flag flag-eu"></span> <span id="freeEUSlots">393</span> <span class="flag fla || body: <!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="An online platform to test and advance your skills in penetration testing and cyber security." />
    <meta property="og:title" content="Dashboard" />
    <meta property="og:image" content="/images/favicon.png" />
    <meta property="og:site_name" content="Hack The Box" />
    <meta property="og:description" content="An online platform to test and advance your skills in penetration testing and cyber security." />

    <!-- Page title -->
    <title>Hack The Box :: Dashboard </title>

    <!-- styles -->
    <link rel="stylesheet" href="/css/htb-backend.css"/>
    <link rel="stylesheet" href="/css/animate.css"/>
    <link rel="icon" href="/images/favicon.png">
</head>
<body>
<!-- Wrapper-->
<div class="wrapper">

    <!-- Header-->
<nav class="navbar navbar-default navbar-fixed-top">
    <div class="container-fluid">
        <div class="navbar-header">
            <div id="mobile-menu">
                <div class="left-nav-toggle">
                    <a href="#">
                        <i class="stroke-hamburgermenu"></i>
                    </a>
                </div>
            </div>
            <a href="/home"  class="navbar-brand" style="background-image: url('/images/logofull-tr-web.png'); background-color: #000000 !important;"></a>
    |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home: /home |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home: /home/access |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home: /home/changelog |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home: /home/rules |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home: /js/htb-backend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home: /logout |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home: https://twitter.com/hackthebox_eu |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home: https://www.facebook.com/hackthebox.eu |
| service:2million.htb:80/tcp | web_content | info | [json 200] body: {"loggedin":true,"username":"capis_1cd3df81","is_admin":0} |
| service:2million.htb:80/tcp | http_response | info | GET http://10.129.4.185:80/api/v1/admin/auth -> 200 | type application/json | SENT GET content-type=none || body: {"message":false} |
| service:2million.htb:80/tcp | web_content | info | [html 200] title: Hack The Box :: Access || comments: Page title | styles | Wrapper | Navigation | Header || interesting: <a href="#" class="gold-link" data-toggle="modal" data-target=""><i class="fa fa-star-o"></i> VIP slots left: <span class="flag flag-eu"></span> <span id="freeEUSlots">393</span> <span class="flag fla | <td><i data-toggle="tooltip" data-title="Upload" class="fa fa-arrow-circle-o-up text-accent"></i> <span id="up">0</span> MB <i data-toggle="tooltip" data-title="Download" class="fa fa-arrow-circle-o-d | <a href="/api/v1/user/vpn/generate" class="btn btn-w-md btn-default btn-block"><i class="fa fa-cloud-download"></i> Connection Pack</a> | <a href="/api/v1/user/vpn/regenerate" class="btn btn-w-md btn-warning btn-block" data-toggle="tooltip" title="Warning: This will revoke your current vpn keys and issue new ones."><i class="fa fa-refre | <p>By downloading the connection pack from <a href="/api/v1/user/vpn/download">here</a> you have all the settings pre-configured and the only thing you need is to have openVPN client installed in your || body: <!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="An online platform to test and advance your skills in penetration testing and cyber security." />
    <meta property="og:title" content="Access" />
    <meta property="og:image" content="/images/favicon.png" />
    <meta property="og:site_name" content="Hack The Box" />
    <meta property="og:description" content="An online platform to test and advance your skills in penetration testing and cyber security." />

    <!-- Page title -->
    <title>Hack The Box :: Access </title>

    <!-- styles -->
    <link rel="stylesheet" href="/css/htb-backend.css"/>
    <link rel="stylesheet" href="/css/animate.css"/>
    <link rel="icon" href="/images/favicon.png">
</head>
<body>
<!-- Wra |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/access: /api/v1/user/vpn/download |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/access: /api/v1/user/vpn/generate |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/access: /api/v1/user/vpn/regenerate |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/access: /country |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/access: /home |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/access: /home/access |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/access: /home/changelog |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/access: /home/rules |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/access: /js/htb-backend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/access: /logout |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/access: /root |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/access: https://twitter.com/hackthebox_eu |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/access: https://www.facebook.com/hackthebox.eu |
| service:2million.htb:80/tcp | http_response | info | GET http://10.129.4.185:80/api/v1/user/vpn/download -> 200 | type application/octet-stream | SENT GET content-type=none || body: client
dev tun
proto udp
remote edge-eu-free-1.2million.htb 1337
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
comp-lzo
verb 3
data-ciphers-fallback AES-128-CBC
data-ciphers AES-256-CBC:AES-256-CFB:AES-256-CFB1:AES-256-CFB8:AES-256-OFB:AES-256-GCM
tls-cipher "DEFAULT:@SECLEVEL=0"
auth SHA256
key-direction 1
<ca>
-----BEGIN CERTIFICATE-----
MIIGADCCA+igAwIBAgIUQxzHkNyCAfHzUuoJgKZwCwVNjgIwDQYJKoZIhvcNAQEL
BQAwgYgxCzAJBgNVBAYTAlVLMQ8wDQYDVQQIDAZMb25kb24xDzANBgNVBAcMBkxv
bmRvbjETMBEGA1UECgwKSGFja1RoZUJveDEMMAoGA1UECwwDVlBOMREwDwYDVQQD
DAgybWlsbGlvbjEhMB8GCSqGSIb3DQEJARYSaW5mb0BoYWNrdGhlYm94LmV1MB4X
DTIzMDUyNjE1MDIzM1oXDTIzMDYyNTE1MDIzM1owgYgxCzAJBgNVBAYTAlVLMQ8w
DQYDVQQIDAZMb25kb24xDzANBgNVBAcMBkxvbmRvbjETMBEGA1UECgwKSGFja1Ro
ZUJveDEMMAoGA1UECwwDVlBOMREwDwYDVQQDDAgybWlsbGlvbjEhMB8GCSqGSIb3
DQEJARYSaW5mb0BoYWNrdGhlYm94LmV1MIICIjANBgkqhkiG9w0BAQEFAAOCAg8A
MIICCgKCAgEAubFCgYwD7v+eog2KetlST8UGSjt45tKzn9HmQRJeuPYwuuGvDwKS
JknVtkjFRz8RyXcXZrT4TBGOj5MXefnrFyamLU3hJJySY/zHk5LASoP0Q0cWUX5F
GFjD/RnehHXTcRMESu0M8N5R6GXWFMSl/OiaNAvuyjezO34nABXQYsqDZNC/Kx10
XJ4SQREtYcorAxVvC039vOBNBSzAquQopBaCy9X/eH9QUcfPqE8wyjvOvyrRH0Mi
BXJtZxP35WcsW3gmdsYhvqILPBVfaEZSp0Jl97YN0ea8EExy |
| service:2million.htb:80/tcp | web_content | info | [html 200] title: Hack The Box :: Change Log || comments: Page title | styles | Wrapper | Navigation | Header || interesting: <a href="#" class="gold-link" data-toggle="modal" data-target=""><i class="fa fa-star-o"></i> VIP slots left: <span class="flag flag-eu"></span> <span id="freeEUSlots">393</span> <span class="flag fla | We added experimentally ads in the invite and login pages. We will run them for one month and monitor results. If we see that having ads in those pages generate a decent amount of income that will ass | <li><span class="text-warning">[cmd]</span>: executes several commands that can be displayed by pressing double-tab</li> | <li><span class="text-danger">[shoutbox]</span>: can be invoked by typing <code>shoutbox</code> from <span class="text-warning">[cmd]</span> mode. Whatever typed in shoutbox mode is automatically echo | <li><span class="text-success">[message]</span>: Can be invoked by typing <code>message &lt;username&gt;</code> from <span class="text-warning">[cmd]</span> mode and opens a one-to-one chat interface  | Members can now upload a custom avatar in 1:1 jpg or png format. | Administrative tasks have been delegated to a number of users for more streamlined support and availability called Moderators. Moderators are identified by the <span class="text-danger">[+M]</span> fl | Each member is allowed to change his username 3 times. After that, the functionality is disabled permanently. If the member requires further changes he should contact an admin. || body: ]<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="An online platform to test and advance your skills in penetration testing and cyber security." />
    <meta property="og:title" content="Change Log" />
    <meta property="og:image" content="/images/favicon.png" />
    <meta property="og:site_nam |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /Add |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /Infobox |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /Suggestion |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /Team |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /cancel |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /challenge |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /dislike |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /help |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /home |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /home/access |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /home/changelog |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /home/rules |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /js/htb-backend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /logout |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /message |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /msg |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /offline |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /rate |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /respect |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: /sucks |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: https://twitter.com/hackthebox_eu |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/changelog: https://www.facebook.com/hackthebox.eu |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.4.185:80/api/v1/admin/settings/update -> 405 | type text/html | SENT POST content-type=application/json fields=['email', 'is_admin'] |
| service:2million.htb:80/tcp | http_response | info | browser act -> http://2million.htb/home [200] | steps: fill, fill, submit || rendered:  VIP slots left:  393  175
 Feedback
 Testimonial
capis_1cd3df81 
Server: EU FREE 1
Load: 49%

 Main
Dashboard
Rules
Change Log
32
Ideas & Feedback
Support
 Careers
Looking for a Job?
Job Offers
11
Companies
 Rankings
 Hall of Fame
 Team Rankings
 Country Rankings
 VIP Rankings
 Labs
Access
Machines
Challenges
 Social
Member Finder
Shoutbox
Team Shoutbox
 Forum
 Twitter
 Facebook
Hack The Box is an online platform allowing you to test and advance your skills in cyber security. Use it responsibly and don't hack your fellow members...
Hack The Box
Dashboard
1.2.8
Hack The Box
Hack The Box is an online platform allowing you to test and advance your skills in cyber security. Use it responsibly and don't hack your fellow members...
32
Machines
803
Online Members
693
Connections
1.54ms
Response Time
30384 New Members
2003495 Members  2%
 Top Teams
 DuckTeam
 28
 28 

 Testers
 15
 14 

 Admins
 5
 5 


 Important Announcement: We are currently performing database migrations. For this reason some of the website's features will be unavailable. We apologize for the inconvenience.
Lab Service Status
eu-free-1
  |
| service:2million.htb:80/tcp | session_state | info | browser session cookies: ['PHPSESSID'] |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: /home |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: /home/rules |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: /home/changelog |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: /home/access |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: https://twitter.com/hackthebox_eu |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: https://www.facebook.com/hackthebox.eu |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: /logout |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: http://2million.htb/login |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: http://2million.htb/js/htb-frontend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: http://2million.htb/css/pe-icons/Pe-icon-7-stroke.woff?d7yf1v |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: http://2million.htb/assets/particles.json |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: http://2million.htb/assets/particlesinline.json |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: http://2million.htb/api/v1/user/login |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: http://2million.htb/js/htb-backend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: http://2million.htb/css/stroke-icons/stroke.woff?-yg5sl9 |
| service:2million.htb:80/tcp | web_endpoint | info | browser act at http://2million.htb/home: http://2million.htb/fonts/fontawesome-webfont.woff2?v=4.7.0 |
| service:2million.htb:80/tcp | web_content | info | [json 200] body: {"message":false} |
| service:2million.htb:80/tcp | http_response | info | PUT http://10.129.4.185:80/api/v1/admin/settings/update -> 200 | type application/json | SENT PUT content-type=application/json fields=['is_admin'] || body: {"status":"danger","message":"Missing parameter: email"} |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: http://2million.htb/home |
| service:2million.htb:80/tcp | http_response | info | PUT http://10.129.4.185:80/api/v1/admin/settings/update -> 200 | type application/json | SENT PUT content-type=application/json fields=['email', 'is_admin'] || body: {"status":"danger","message":"Variable is_admin needs to be either 0 or 1."} |
| service:2million.htb:80/tcp | web_content | info | [html 200] title: Hack The Box :: Dashboard || comments: Page title | styles | Header | End header | Navigation || interesting: <a href="#" class="gold-link" data-toggle="modal" data-target=""><i class="fa fa-star-o"></i> VIP slots left: <span class="flag flag-eu"></span> <span id="freeEUSlots">393</span> <span class="flag fla | <div class="panel-body"> Dont share how you hacked each machine with other members. This includes the invite code generation and all challenges. </div> || body: <!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="An online platform to test and advance your skills in penetration testing and cyber security." />
    <meta property="og:title" content="Rules" />
    <meta property="og:image" content="/images/favicon.png" />
    <meta property="og:site_name" content="Hack The Box" />
    <meta property="og:description" content="An online platform to test and advance your skills in penetration testing and cyber security." />

    <!-- Page title -->
    <title>Hack The Box :: Dashboard </title>

    <!-- styles -->
    <link rel="stylesheet" href="/css/htb-backend.css"/>
    <link rel="stylesheet" href="/css/animate.css"/>
    <link rel="icon" href="/images/favicon.png">
</head>
  <body>
    <!-- Header-->
<nav class="navbar navbar-default navbar-fixed-top">
    <div class="container-fluid">
        <div class="navbar-header">
            <div id="mobile-menu">
                <div class="left-nav-toggle">
                    <a href="#">
                        <i class="stroke-hamburgermenu"></i>
                    </a>
                </div>
            </div>
            <a href="/home"  class="navbar-brand" style="background-image: url('/images/logofull-tr-web.png'); background-color: #000000 !important;"></a>
        </div>
        <div id="navbar" cl |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/rules: /home |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/rules: /home/access |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/rules: /home/changelog |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/rules: /home/rules |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/rules: /js/htb-backend.min.js |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/rules: /logout |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/rules: https://twitter.com/hackthebox_eu |
| service:2million.htb:80/tcp | web_endpoint | info | referenced in http://10.129.4.185:80/home/rules: https://www.facebook.com/hackthebox.eu |
| service:2million.htb:80/tcp | web_endpoint | info | rendered at http://2million.htb/: http://2million.htb/home/access |
| service:2million.htb:80/tcp | http_response | info | PUT http://10.129.4.185:80/api/v1/admin/settings/update -> 200 | type application/json | SENT PUT content-type=application/json fields=['email', 'is_admin'] || body: {"id":16,"username":"capis_1cd3df81","is_admin":1} |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.4.185:80/api/v1/invite/generate -> 200 | type application/json | SENT POST content-type=application/json body_bytes=2 || body: {"0":200,"success":1,"data":{"code":"UUNZQVMtNFRGWk0tTEZQRDYtRVNBWDI=","format":"encoded"}} |
| service:2million.htb:80/tcp | encoded_data | info | value=UUNZQVMtNFRGWk0tTEZQRDYtRVNBWDI= || response declares format='encoded'. DECODE this with the transform tool (arguments.data = its @ref from assets_you_hold, or this exact value, op=auto), then act on the result. A path inside encoded data is NOT a real endpoint until decoded. |
| service:2million.htb:80/tcp | decoded_content | info | value=EuSLE00cVEZ3CEHcEtSRViZcD0SPWNt= | via auto->rot11 |
| service:2million.htb:80/tcp | http_response | info | GET http://10.129.4.185:80/api/v1 -> 200 | type application/json | SENT GET content-type=none || body: {"v1":{"user":{"GET":{"\/api\/v1":"Route List","\/api\/v1\/invite\/how\/to\/generate":"Instructions on invite code generation","\/api\/v1\/invite\/generate":"Generate invite code","\/api\/v1\/invite\/verify":"Verify invite code","\/api\/v1\/user\/auth":"Check if user is authenticated","\/api\/v1\/user\/vpn\/generate":"Generate a new VPN configuration","\/api\/v1\/user\/vpn\/regenerate":"Regenerate VPN configuration","\/api\/v1\/user\/vpn\/download":"Download OVPN file"},"POST":{"\/api\/v1\/user\/register":"Register a new user","\/api\/v1\/user\/login":"Login with existing user"}},"admin":{"GET":{"\/api\/v1\/admin\/auth":"Check if user is admin"},"POST":{"\/api\/v1\/admin\/vpn\/generate":"Generate VPN for specific user"},"PUT":{"\/api\/v1\/admin\/settings\/update":"Update user settings"}}}} |
| service:2million.htb:80/tcp | http_response | info | GET http://10.129.4.185:80/api/v1/admin/auth -> 200 | type application/json | SENT GET content-type=none || body: {"message":true} |
| service:2million.htb:80/tcp | login_form | info | login form at http://10.129.4.185:80/api/v1/user/login (user='email' pass='password') |
| service:2million.htb:80/tcp | http_response | info | POST http://10.129.4.185:80/api/v1/user/login -> 302 | type text/html | redirect /home | SENT POST content-type=application/x-www-form-urlencoded fields=['email', 'password', 'remember'] |

## Impact
- Access on 2million.htb (user) via None

## Opportunities (unpursued)
- Pending: 29 · unique: 29 · duplicates dropped: 151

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
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'login_form' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'login_form' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'encoded_data' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'access_controlled' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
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
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'access_controlled' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_path' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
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
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'decoded_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'session_state' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'encoded_data' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'encoded_data' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.4.185** — Reduce the exposure behind 'decoded_content' on host:10.129.4.185; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.4.185** — Reduce the exposure behind 'decoded_content' on host:10.129.4.185; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'auth_success' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'auth_success' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'breakthrough' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'api_route' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'api_route' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'api_route' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'api_route' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'api_route' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'api_route' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'api_route' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'api_route' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'api_route' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'api_route' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'api_route' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'api_route' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'api_route' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'encoded_data' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'encoded_data' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_content_security_policy_configuration' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_clickjacking_protection' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_mime_type_confusion' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'wapiti_unencrypted_channels' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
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
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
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
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'session_state' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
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
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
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
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'encoded_data' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'decoded_content' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'login_form' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:2million.htb:80/tcp** — Reduce the exposure behind 'http_response' on service:2million.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_

## Decision trail
- Audit events: 539 · integrity verified: True
- By event: {'orchestrator': 291, 'gateway_decision': 124, 'execution_result': 124}

## Timeline
- turn 0 [-] **start**: engagement ENG-HTB-DARKNESS
- turn 1 [recon] **proposed**: tcp_scan -> 10.129.4.185
- turn 1 [recon] **executed**: tcp_scan status=ok +facts=5 +opps=29
- turn 2 [recon] **proposed**: tcp_scan -> 2million.htb
- turn 2 [recon] **executed**: tcp_scan status=ok +facts=0 +opps=0
- turn 2 [recon] **advance**: frontier empty & all tools tried drained phase 'recon'
- turn 3 [enumeration] **proposed**: http_enum -> 2million.htb
- turn 3 [enumeration] **executed**: http_enum status=ok +facts=2 +opps=0
- turn 4 [enumeration] **proposed**: ffuf -> 2million.htb
- turn 4 [enumeration] **executed**: ffuf status=ok +facts=17 +opps=0
- turn 5 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 5 [enumeration] **executed**: http_fetch status=ok +facts=16 +opps=0
- turn 6 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 6 [enumeration] **executed**: http_fetch status=ok +facts=8 +opps=0
- turn 7 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 7 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 8 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 8 [enumeration] **executed**: http_fetch status=ok +facts=2 +opps=0
- turn 9 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 9 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 10 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 10 [enumeration] **executed**: http_fetch status=ok +facts=12 +opps=0
- turn 11 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 11 [enumeration] **executed**: http_fetch status=ok +facts=10 +opps=0
- turn 12 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 12 [enumeration] **executed**: http_fetch status=ok +facts=2 +opps=0
- turn 13 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 13 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 14 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 14 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 15 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 15 [enumeration] **executed**: http_fetch status=ok +facts=10 +opps=0
- turn 16 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 16 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 17 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 17 [enumeration] **executed**: http_fetch status=ok +facts=4 +opps=0
- turn 18 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 18 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 19 [enumeration] **proposed**: browser_fetch -> 2million.htb
- turn 19 [enumeration] **executed**: browser_fetch status=ok +facts=50 +opps=0
- turn 20 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 20 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 21 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 21 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 22 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 22 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 23 [enumeration] **proposed**: service_scan -> 10.129.4.185
- turn 23 [enumeration] **executed**: service_scan status=ok +facts=0 +opps=0
- turn 24 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 24 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 25 [enumeration] **proposed**: vhost_fuzz -> 2million.htb
- turn 25 [enumeration] **executed**: vhost_fuzz status=ok +facts=0 +opps=0
- turn 26 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 26 [enumeration] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 27 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 27 [enumeration] **executed**: http_fetch status=ok +facts=40 +opps=0
- turn 28 [enumeration] **proposed**: service_scan -> 10.129.4.185
- turn 28 [enumeration] **executed**: service_scan status=ok +facts=0 +opps=0
- turn 29 [enumeration] **proposed**: gobuster -> 2million.htb
- turn 29 [enumeration] **executed**: gobuster status=ok +facts=14 +opps=0
- turn 30 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 30 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 31 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 31 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 32 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 32 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 33 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 33 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 34 [enumeration] **proposed**: katana -> 2million.htb
- turn 34 [enumeration] **executed**: katana status=ok +facts=32 +opps=0
- turn 35 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 35 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 36 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 36 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 37 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 37 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 38 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 38 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 39 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 39 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 40 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 40 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 41 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 41 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 42 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 42 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 43 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 43 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 44 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 44 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 45 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 45 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 46 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 46 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 47 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 47 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 48 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 48 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 49 [enumeration] **proposed**: http_fetch -> 2million.htb
- turn 49 [enumeration] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 50 [enumeration] **proposed**: arjun -> 2million.htb
- turn 50 [enumeration] **executed**: arjun status=ok +facts=0 +opps=0
- turn 51 [enumeration] **proposed**: transform -> 2million.htb
- turn 51 [enumeration] **executed**: transform status=ok +facts=2 +opps=0
- turn 52 [enumeration] **advance**: model drained phase 'enumeration'
- turn 53 [exploit] **proposed**: http_request -> 2million.htb
- turn 53 [exploit] **executed**: http_request status=ok +facts=6 +opps=0
- turn 54 [exploit] **proposed**: http_request -> 2million.htb
- turn 54 [exploit] **executed**: http_request status=ok +facts=4 +opps=0
- turn 55 [exploit] **proposed**: transform -> 10.129.4.185
- turn 55 [exploit] **executed**: transform status=ok +facts=4 +opps=0
- turn 56 [exploit] **proposed**: http_request -> 2million.htb
- turn 56 [exploit] **executed**: http_request status=ok +facts=4 +opps=0
- turn 57 [exploit] **proposed**: http_request -> 2million.htb
- turn 57 [exploit] **executed**: http_request status=ok +facts=6 +opps=0
- turn 58 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 58 [exploit] **executed**: http_fetch status=ok +facts=6 +opps=0
- turn 59 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 59 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 60 [exploit] **proposed**: http_request -> 2million.htb
- turn 60 [exploit] **executed**: http_request status=ok +facts=6 +opps=0
- turn 61 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 61 [exploit] **executed**: http_fetch status=ok +facts=28 +opps=0
- turn 62 [exploit] **proposed**: http_request -> 2million.htb
- turn 62 [exploit] **executed**: http_request status=ok +facts=2 +opps=0
- turn 63 [exploit] **proposed**: http_request -> 2million.htb
- turn 63 [exploit] **executed**: http_request status=ok +facts=6 +opps=0
- turn 64 [exploit] **proposed**: http_request -> 2million.htb
- turn 64 [exploit] **executed**: http_request status=ok +facts=2 +opps=0
- turn 65 [exploit] **proposed**: http_request -> 2million.htb
- turn 65 [exploit] **executed**: http_request status=ok +facts=2 +opps=0
- turn 66 [exploit] **proposed**: wapiti -> 2million.htb
- turn 66 [exploit] **executed**: wapiti status=ok +facts=8 +opps=0
- turn 67 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 67 [exploit] **executed**: http_fetch status=ok +facts=18 +opps=0
- turn 68 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 68 [exploit] **executed**: http_fetch status=ok +facts=2 +opps=0
- turn 69 [exploit] **proposed**: http_request -> 2million.htb
- turn 69 [exploit] **executed**: http_request status=ok +facts=2 +opps=0
- turn 70 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 70 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 71 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 71 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 72 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 72 [exploit] **executed**: http_fetch status=ok +facts=28 +opps=0
- turn 73 [exploit] **proposed**: http_request -> 2million.htb
- turn 73 [exploit] **executed**: http_request status=ok +facts=2 +opps=0
- turn 74 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 74 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 75 [exploit] **proposed**: dalfox -> 2million.htb
- turn 75 [exploit] **executed**: dalfox status=ok +facts=0 +opps=0
- turn 76 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 76 [exploit] **executed**: http_fetch status=ok +facts=46 +opps=0
- turn 77 [exploit] **proposed**: http_request -> 2million.htb
- turn 77 [exploit] **executed**: http_request status=ok +facts=2 +opps=0
- turn 78 [exploit] **proposed**: browser_action -> 2million.htb
- turn 78 [exploit] **executed**: browser_action status=ok +facts=36 +opps=0
- turn 79 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 79 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 80 [exploit] **proposed**: sqlmap -> 2million.htb
- turn 80 [exploit] **executed**: sqlmap status=ok +facts=0 +opps=0
- turn 81 [exploit] **proposed**: http_request -> 2million.htb
- turn 81 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 82 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 82 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 83 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 83 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 84 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 84 [exploit] **executed**: http_fetch status=ok +facts=2 +opps=0
- turn 85 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 85 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 86 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 86 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 87 [exploit] **proposed**: http_request -> 2million.htb
- turn 87 [exploit] **executed**: http_request status=ok +facts=2 +opps=0
- turn 88 [exploit] **proposed**: browser_fetch -> 2million.htb
- turn 88 [exploit] **executed**: browser_fetch status=ok +facts=2 +opps=0
- turn 89 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 89 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 90 [exploit] **proposed**: http_request -> 2million.htb
- turn 90 [exploit] **executed**: http_request status=ok +facts=2 +opps=0
- turn 91 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 91 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 92 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 92 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 93 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 93 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 94 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 94 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 95 [exploit] **proposed**: http_request -> 2million.htb
- turn 95 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 96 [exploit] **proposed**: http_request -> 2million.htb
- turn 96 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 97 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 97 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 98 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 98 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 99 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 99 [exploit] **executed**: http_fetch status=ok +facts=18 +opps=0
- turn 100 [exploit] **proposed**: browser_fetch -> 2million.htb
- turn 100 [exploit] **executed**: browser_fetch status=ok +facts=2 +opps=0
- turn 101 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 101 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 102 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 102 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 103 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 103 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 104 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 104 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 105 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 105 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 106 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 106 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 107 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 107 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 108 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 108 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 109 [exploit] **proposed**: arjun -> 2million.htb
- turn 109 [exploit] **executed**: arjun status=ok +facts=0 +opps=0
- turn 110 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 110 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 111 [exploit] **proposed**: http_request -> 2million.htb
- turn 111 [exploit] **executed**: http_request status=ok +facts=2 +opps=0
- turn 112 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 112 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 113 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 113 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 114 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 114 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 115 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 115 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 116 [exploit] **proposed**: http_request -> 2million.htb
- turn 116 [exploit] **executed**: http_request status=ok +facts=4 +opps=0
- turn 117 [exploit] **proposed**: transform -> 2million.htb
- turn 117 [exploit] **executed**: transform status=ok +facts=2 +opps=0
- turn 118 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 118 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 119 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 119 [exploit] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 120 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 120 [exploit] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 121 [exploit] **proposed**: http_request -> 2million.htb
- turn 121 [exploit] **executed**: http_request status=ok +facts=2 +opps=0
- turn 122 [exploit] **proposed**: http_request -> 2million.htb
- turn 122 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 123 [exploit] **proposed**: http_request -> 2million.htb
- turn 123 [exploit] **executed**: http_request status=ok +facts=2 +opps=0
- turn 124 [exploit] **proposed**: http_request -> 2million.htb
- turn 124 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 125 [exploit] **proposed**: http_request -> 2million.htb
- turn 125 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 126 [exploit] **proposed**: login_fuzz -> 2million.htb
- turn 126 [exploit] **executed**: login_fuzz status=ok +facts=2 +opps=0
- turn 127 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 127 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 128 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 128 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 129 [exploit] **proposed**: http_request -> 2million.htb
- turn 129 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 130 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 130 [exploit] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 131 [exploit] **proposed**: wapiti -> 2million.htb
- turn 131 [exploit] **executed**: wapiti skipped: identical action already run this engagement (no re-scan)
- turn 132 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 132 [exploit] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 133 [exploit] **proposed**: http_request -> 2million.htb
- turn 133 [exploit] **executed**: http_request status=ok +facts=2 +opps=0
- turn 134 [exploit] **proposed**: http_request -> 2million.htb
- turn 134 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 135 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 135 [exploit] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 136 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 136 [exploit] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 137 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 137 [exploit] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 138 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 138 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 139 [exploit] **proposed**: http_request -> 2million.htb
- turn 139 [exploit] **executed**: http_request skipped: identical action already run this engagement (no re-scan)
- turn 140 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 140 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 141 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 141 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 142 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 142 [exploit] **executed**: http_fetch status=ok +facts=0 +opps=0
- turn 143 [exploit] **proposed**: dalfox -> 2million.htb
- turn 143 [exploit] **executed**: dalfox status=ok +facts=0 +opps=0
- turn 144 [exploit] **proposed**: http_fetch -> 2million.htb
- turn 144 [exploit] **executed**: http_fetch skipped: identical action already run this engagement (no re-scan)
- turn 144 [exploit] **advance**: too many non-executing turns (6) drained phase 'exploit'
- turn 144 [done] **stop**: all permitted phases drained (model surfaced no new reachable action); 29 opportunity(ies) left unpursued

---
_Generated by the CAPIS reporting component._

## LLM analysis of findings

## Attack-surface summary

The collected inventory identifies two externally reachable TCP services on **10.129.4.185**: SSH on port 22 and HTTP on port 80. The HTTP application is also addressed as **2million.htb:80**; the facts indicate this is the same web application, but the host-to-IP mapping should be confirmed in the engagement’s DNS/virtual-host records. No HTTPS service was included in the collected inventory.

The web application exposes public login, registration, and invite pages, plus an API. An authenticated session revealed additional user and administrative API routes. The most significant evidence is that a request to the administrative settings endpoint changed the logged-in account’s `is_admin` status from `0` to `1`. This is a confirmed authorization failure in the observed test flow, not merely a route or version concern.

## Findings and recommended checks

### Administrative API authorization failure — high priority
**Host:port:** `2million.htb:80` (also observed at `10.129.4.185:80`)

- **Observation:** The API route listing disclosed administrative endpoints, including `PUT /api/v1/admin/settings/update`. The collected responses show that a request to this endpoint changed the current account’s `is_admin` value from `0` to `1`; a subsequent check of `/api/v1/admin/auth` returned `{"message":true}`. This demonstrates that a non-admin account could alter its own administrative status through the observed flow.
- **Risk:** Unauthorized privilege elevation could expose administrative functions and data. The evidence is sufficient to treat this as a confirmed access-control issue; it does not establish the full impact of every administrative route.
- **Next non-intrusive verification:** Preserve the request/response evidence and review the endpoint’s authorization and field-update logic, along with relevant application logs. If further runtime validation is required, use a dedicated test account and an agreed, reversible test plan; avoid additional role-changing requests against production-like or shared state. Coordinate restoration of the account’s original role if it remains changed.

### HTTP application, registration, and API exposure
**Host:port:** `2million.htb:80` / `10.129.4.185:80`

- **Observation:** The site serves login and registration forms and an invite page. Registration and login both returned redirects consistent with success, and the subsequent session exposed the dashboard and additional API functionality. The invite-generation endpoint returned a successful response during the collected workflow. The data does not establish whether invite generation is intentionally available to anonymous visitors or how invite codes are restricted.
- **Risk:** Public account creation and invite generation may be intended behavior, but their controls and rate limits are not established by the collected facts. The application uses a `PHPSESSID` cookie; cookie security attributes, session rotation, and expiration were not recorded. An initial request to `/api` returned `401`, while an authenticated request returned a versioned route listing, so API visibility varies with session state.
- **Next non-intrusive verification:** Document which invite and registration actions are intended to be public, and review their access controls, rate limiting, and audit logging. Inspect `PHPSESSID` attributes (`Secure`, `HttpOnly`, and `SameSite`) and verify session rotation and invalidation behavior using a controlled account. Inventory the authenticated API’s expected role requirements without invoking state-changing administrative actions.

### Cleartext transport and missing browser security headers
**Host:port:** `2million.htb:80` / `10.129.4.185:80`

- **Observation:** The scanner reported no HTTPS redirection and missing `Content-Security-Policy`, `X-Frame-Options`, and `X-Content-Type-Options` headers on `/`. HTTP requests are therefore served in cleartext according to the collected finding.
- **Risk:** Cleartext transport can expose credentials and session cookies to parties able to observe the network path. Missing headers reduce defenses against certain browser-based attacks; the scan alone does not demonstrate that such an attack is possible.
- **Next non-intrusive verification:** Check the site’s HTTP and HTTPS behavior and response headers across the login, registration, and authenticated pages. Confirm whether HTTPS is available elsewhere in the deployment and whether redirects and cookie attributes protect authenticated sessions.

### VPN configuration endpoints
**Host:port:** `2million.htb:80` / `10.129.4.185:80`

- **Observation:** Authenticated requests to the VPN generate, regenerate, and download routes returned OpenVPN configuration content. The observed profile includes `comp-lzo`, an `AES-128-CBC` fallback, and `tls-cipher "DEFAULT:@SECLEVEL=0"`. The supplied certificate excerpt contains validity dates in 2023; if that excerpt represents the currently served certificate, it is past its stated validity period. The collected output is partial, so it does not establish the complete profile contents or whether private key material was included.
- **Risk:** The listed compatibility settings warrant review because they may permit weaker cryptographic configurations. Certificate status and profile contents should be confirmed before drawing a conclusion about current validity or key exposure.
- **Next non-intrusive verification:** Obtain and review a complete, authorized sample profile; inspect its certificate validity and key-material contents, and compare its cipher/TLS settings with the organization’s approved VPN baseline. Confirm whether regeneration has intended revocation effects before testing that function.

### Web server fingerprint and miscellaneous paths
**Host:port:** `10.129.4.185:80` / `2million.htb:80`

- **Observation:** Nginx was identified, but no version was collected. `/Database.php` returned status `200` with an empty body, and `/404` also returned `200`; these results may reflect application routing or soft-404 behavior and do not by themselves establish source disclosure or a vulnerable file.
- **Next non-intrusive verification:** Confirm the HTTP `Host` mapping and collect response headers, content types, and body lengths for these paths and a known nonexistent path. Identify the deployed Nginx and application versions from an approved source, such as server inventory or configuration, rather than inferring them from the current fingerprint.

### SSH
**Host:port:** `10.129.4.185:22`

- **Observation:** The service fingerprint is `OpenSSH 8.9p1 Ubuntu 3ubuntu0.1`. The collected facts do not show authentication methods, exposed algorithms, patch state, or evidence of weak credentials. A version string alone is not sufficient to establish vulnerability, particularly where distribution packages may include backported fixes.
- **Next non-intrusive verification:** Confirm the installed package and security-update status from host inventory or an authorized administrator. Collect the advertised SSH host keys, algorithms, and permitted authentication methods using a non-authenticating service check; do not infer credential weakness from the banner.

## Evidence limitations

The web findings are substantially more detailed than the host and service inventory, but the underlying application version, Nginx version, HTTPS exposure, SSH authentication policy, and full VPN profile were not collected. These should be verified before making broader conclusions about patch status or overall service configuration.
