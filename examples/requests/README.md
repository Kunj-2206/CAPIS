# Login fuzzing is now DYNAMIC — no saved request file needed

You do **not** capture or save a `login.req` per target anymore. The `login_fuzz` tool
(`capis/tools/login_probe.py`) generates the request at runtime:

1. It fetches the target (and common login paths on the same host) and **auto-detects the login
   form** — action, method, the username field, the password field, and any hidden/CSRF fields.
2. It calibrates a baseline by submitting a couple of random (non-existent) usernames with a
   deliberately **wrong** fixed password.
3. It submits each username from the wordlist with that wrong password and reports the ones whose
   response **differs** from the invalid baseline (user enumeration).

It never submits a real credential and records no secret. Password spraying / brute force is a
separate, explicitly-approved step.

## Configure (optional)
```powershell
# a bigger username list (otherwise a small packaged shortlist is used):
$env:CAPIS_USERLIST = "C:\path\to\allusers.txt"
```
If the login form isn't on the site root, the model can point the probe at it with
`arguments.path = /login` (the probe also auto-tries common login paths).

`login_fuzz` is **exploit-class**: every run is approval-gated (`[y/N]`) and runs through the
sealed-lab executor, because it sends real (wrong-password) login attempts.

> If you previously extracted a `login.req` here from an earlier build, you can delete it — it is
> no longer used.
