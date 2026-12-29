# Architecture

```mermaid
flowchart LR
  browser[Browser on LAN or MGMT] -- HTTPS 443 --> web
  subgraph machine[Ubuntu machine]
    web["fwcore-web<br>user fwcore, no root rights"] -- Unix socket --> helper["fwcore-helper<br>root, limited capabilities"]
    console[fwctl on the console] --> helper
    helper -- one transaction --> table[nftables table inet fwcore]
    helper --> state[(versions, state, audit log)]
    boot[fwcore-boot] -- before the network starts --> table
  end
```

| Part | File | Job |
| --- | --- | --- |
| Model | `model.py` | Checks a JSON configuration. Anything unknown is refused. |
| Compiler | `compiler.py` | Turns the model into one nftables script. |
| Engine | `engine.py` | Safe apply: countdown, confirm, rollback, boot, recovery. |
| Kernel | `kernel.py` | The only code that changes the running system. |
| Helper | `helper.py` | Offers the engine to the web app over a Unix socket. |
| Web app | `web.py`, `auth.py`, `static/` | HTTPS, login, sessions and the pages. |

## A change, step by step

1. The page sends the whole configuration. The helper checks it and asks nftables to check the rules.
2. The helper writes "version N is pending" to disk, then loads the rules in one transaction and starts the countdown.
3. The web app closes every other connection, so the browser must come back over a new one.
4. A confirm counts only with the one-time token and over a connection opened after the change.
5. Without a confirm, or if the helper or the machine stops, the last confirmed version comes back.

## Order of checks in the rules

IPv6 block, isolated devices, open connections, guest networks, your rules from top to bottom, port forwards,
then block and log. Isolation comes before open connections, so it cuts a running download.
