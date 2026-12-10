# homebridge-pecron-ac

A [Homebridge](https://homebridge.io) plugin exposing the **AC output of your Pecron portable power station as a simple HomeKit switch** — plus the state of charge as a standard battery service. Tested on the F5000LFP; other app-controlled models (E300LFP … E3800LFP, F1000/F3000LFP, WB12200) share the same protocol and should work.

This plugin is fully self-contained — you provide your Pecron username and password once; everything else (LAN client, encrypted credential vault, auto-discovery, cloud fallback) is built in. No external services, no data pipeline to assemble. The whole thing runs as its own child bridge, so it stays isolated from your other plugins.

Please note: I will not be creating or deploying any version of a DC output enabler. Providing the wrong DC voltage to equipment can release the magic blue smoke.

**Responsiveness caveat (F5000LFP):** this plugin is *not* great at reading the unit's state through Pecron's cloud API, and that has hard limits you should expect: the API is a rate-limited REST endpoint (~1280 calls/day/account) with no push channel. Toggling **from HomeKit** feels instant (optimistic mirroring), but changes made **in the Pecron app** can only be discovered when the plugin polls — so they appear in HomeKit with poll latency, not instantly. The poller is adaptive (see below) to keep that delay small, but app-side adjustments will always be noticeably slower than HomeKit-side ones. This is an API limitation, not a bug.

What appears in Home:

- An **Outlet** switch that toggles the AC output — mirrored optimistically, so flips feel instant in HomeKit; the physical button on the unit is picked up too
- A **Battery** service showing state of charge (with low-battery status), like any other battery accessory
- The standard Information service (manufacturer / model / serial)

## How it works
Two data paths, used automatically:

1. **Direct LAN control (TCP port 6607).** Pecron stations listen on your local network and speak an encrypted TTLV protocol (reverse-engineered from the official app; wire format verified against [attractify-logan/pecron-monitor](https://github.com/attractify-logan/pecron-monitor)). On models whose firmware honours it, everything runs over your LAN with no cloud dependency.
2. **Pecron cloud API.** One-time bootstrap: the local TCP transport authenticates with a per-device auth key that Pecron only dispenses through its cloud API, so on first run the plugin logs in once with your app credentials, fetches the auth key and device keys, stores them in an encrypted credential file, and removes the plaintext copy from the Homebridge config. If LAN reads then repeatedly return nothing, the plugin falls back to polling/controlling via Pecron's regional cloud endpoint — deliberately gentle (default every 10 minutes, ~144 polls/day against Pecron's ~1280/day quota).

**The F5000LFP caveat.** On the F5000LFP the WiFi module completes the TCP handshake but the firmware silently ignores local read requests and drops local control writes (a known quirk in the reference projects above). The plugin detects this on its own — after a few empty reads it warns and switches to the cloud path. Nothing to fix: other models (e.g. E3600/E3800) do answer LAN reads and will stay on the local path — but note those still get their state via polling too, just at LAN speed rather than cloud speed. See Common errors below.

## Requirements

- **Homebridge** v1.x or 2.x, which means Node.js ≥ 18 — that provides the global `fetch` the cloud client uses. There is nothing to `npm install`; the plugin only uses Node built-ins (`crypto`, `net`, `dgram`, `fs`) and global `fetch`.
- **Your Pecron account** — the username/password you use in the official app — and its **region**: `US`, `EU`, or `CN`. It must match where the account was created, or logins fail with a region error code. Google/Apple sign-in accounts need a password set on the account first.
- **The unit online and bound to that account** in the Pecron app.

## Installation

The plugin has zero third-party dependencies, so installing it is just a clone into Homebridge's module path:

```sh
mkdir -p ~/.homebridge/node_modules
git clone https://github.com/fbthpg/homebridge-pecron-ac.git ~/.homebridge/node_modules/homebridge-pecron-ac
```

Then add the platform to your Homebridge config (see Configuration below) and restart Homebridge (`sudo systemctl restart homebridge`, or restart from the Homebridge UI). To update later: `cd ~/.homebridge/node_modules/homebridge-pecron-ac && git pull`, then restart.

There is nothing to build and no packages to install — the plugin only uses Node.js built-ins and global `fetch`.

On first start the plugin logs in to the Pecron cloud once, caches the device auth key in the encrypted credential file, strips the plaintext credentials from the config, and discovers the unit on your LAN (a quick /24 scan for port 6607). You should see:

```
[Pecron AC] One-time cloud setup complete: device auth key cached...
[Pecron AC] Discovered Pecron device at 192.168.x.x
[Pecron AC] Connected to Pecron at 192.168.x.x:6607
```

## Configuration

Add a platform block to your Homebridge config (the UI form is generated from `config.schema.json`):

```json
{
  "platforms": [
    {
      "name": "Pecron",              // display name for the child bridge
      "platform": "PecronAC",
      "email": "you@example.com",    // your Pecron account email — removed from config after first run
      "password": "your-password",   // encrypted to pecron-credentials.enc on first run; you should remove it afterwards
      "region": "US",                // US | EU | CN — where your account was created
      "model": "F5000LFP"            // used to match your device on the account
    }
  ]
}
```

On first run the password is encrypted with **AES-256-GCM** into `~/.homebridge/pecron-credentials.enc` and then removed from your config — the vault keeps working. The shipped `.gitignore` already excludes all credential and runtime files — keep it that way so secrets never get committed.

### Options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `platform` | String | — | **Required.** `PecronAC`. |
| `email` / `password` | String | — | **Required** * your Pecron app credentials, first run only. Removed from the config automatically after bootstrap (a copy of the pre-cleanup config is kept as `config.json.pecron-backup`). Putting new credentials in the config and restarting re-bootstraps the vault. |
| `region` | String | `US` | One of: `US`, `EU`, `CN`. Must match where your account was created; a wrong region fails login with a signature/region error code (see Common errors). |
| `model` | String | `F5000LFP` | Used to match your device against the account's cloud device list. |
| `name` | String | model-based | Display-name override for the accessory. |
| `ip` | String | subnet scan | The unit's local IP, used for LAN control when its firmware honours local reads/writes. Leave empty to auto-discover via a /24 scan for TCP 6607; a DHCP reservation avoids the scan. |
| `pollIntervalSeconds` | Number | `15` | Local polling cadence in seconds (min 3). Costs nothing against the cloud quota. |
| `cloudPollIntervalSeconds` | Number | `600` | **Idle** cloud cadence on the fallback path; 600s = ~144 polls/day, comfortably under Pecron's ~1280/day limit. Clamped to a sane minimum. |
| `cloudFastPollSeconds` | Number | `30` | Cloud cadence **while state is changing** (adaptive burst): changes made in the Pecron app show up in HomeKit within seconds instead of minutes. |
| `cloudActiveWindowSeconds` | Number | `300` | How long the fast burst cadence lasts after the last observed change before relaxing back to idle. |
| `cloudFallback` | Boolean | `true` | Set `false` for strictly-local operation (no cloud polling after bootstrap). |
| `toggleGraceSeconds` | Number | `90` | After a successful toggle, read-backs contradicting the new state are ignored for this long. If they keep contradicting anyway (3×), the plugin stops mirroring the reported AC state and follows its own writes — the self-heal for firmwares that report a bogus switch value. |
| `resetStoredCredentials` | Boolean | `false` | Tick once + save + restart to wipe the encrypted credential file and re-run first-run setup. The plugin unticks it itself after use. |

## Credential security & management

The password and auth key live in `~/.homebridge/pecron-credentials.enc`, encrypted with **AES-256-GCM**; the key is derived with **scrypt** from a machine-bound secret (`/etc/machine-id` on Linux / Raspberry Pi). The file is written mode `0600`. The store is bound to the machine it was created on — copying it to another host fails to decrypt (delete it there and re-run setup).

"Quantum-ready", honestly: for data *at rest* AES-256 is considered quantum-resistant in practice — Grover's algorithm gives only a quadratic speedup against key search (~128 effective bits) and there is no known quantum attack on GCM. NIST's post-quantum standards target *asymmetric* crypto/key exchange, which a password file doesn't use. This store uses strong symmetric crypto rather than experimental PQC algorithms, deliberately.

Managing credentials from the Homebridge UI:

- After a successful first-run login the plugin **removes the email/password from the config automatically** (`removeCredentialsFromConfig`, on by default).
- The settings form shows a **Stored credential status** field (written by the plugin), so you can always see whether credentials/auth key are on file.
- To clear everything and start over, tick **"Reset stored credentials"**, save, and restart. To switch accounts, enter the new email/password *and* tick the reset box in the same save.

## Common errors

| Symptom / message | Cause | Fix |
| --- | --- | --- |
| `Login failed (code 5420)` (also 5015, 5031) | Your account lives on a different regional domain than the configured `region`. | Set `region` to where your account was created (`US` / `EU` / `CN`). The plugin auto-retries known fallback domains, but an explicitly wrong region should be corrected. |
| No data from the unit; battery/outlet update only at the cloud cadence | F5000LFP firmware quirk: the WiFi module accepts the TCP 6607 handshake but never answers local reads (local writes silently fail too). | Nothing to fix — the plugin falls back to the cloud path automatically. E3600/E3800-family units do answer LAN reads and stay on the local path. |
| Connect timeouts / "No data received" | The station's WiFi module may be asleep. | Open the Pecron app briefly to wake it, then retry. Give the unit a DHCP reservation and pin it in `ip`. Verify reachability with `nc -zv <device-ip> 6607`. |
| Wrong device picked from the account | Multiple Pecron devices bound to one account. | Pin `productKey`/`deviceKey` (visible in the app under Device → Settings → Device Info), or run two platform blocks with different `email`s. |
| Decrypt failure after moving machines | The credential file is machine-bound. | Delete `~/.homebridge/pecron-credentials.enc`, put credentials in the config, restart. |

This plugin talks to unofficial, reverse-engineered protocols and endpoints. A Pecron firmware or API change could break it; the reference projects below are the source of truth if behavior changes.

## FAQ

**Do I need to run anything else — a logger, a bridge, Home Assistant?**
No. The plugin is entirely self-contained: it authenticates once, then controls the unit over LAN when its firmware allows (cloud fallback otherwise).

**Why does it show a battery percentage in Home?**
HomeKit accessories with a power source are expected to expose one; the Outlet switch itself carries the on/off state, and the Battery service adds charge % and low-battery status for free.

**Why doesn't adjusting the AC in the Pecron app show up immediately in HomeKit?**
Because of API limitations. The F5000LFP has no push channel and ignores local status reads, so HomeKit only learns about app-side changes when the plugin polls Pecron's cloud — a rate-limited REST API (~1280 calls/day). Since 1.1.2 the poller is adaptive: it bursts at `cloudFastPollSeconds` (default 30s) while state is changing, then relaxes to the idle interval once quiet. That keeps app→HomeKit latency as small as quota allows (tens of seconds while active), but **it will never be as instant as a HomeKit-side toggle** — changes made in the Pecron app are inherently poll-bound. If you accept one caveat per project, make it this one: drive the outlet from HomeKit, use the app for everything else.

**The HomeKit switch flips itself back off after I toggle it.**
It shouldn't: since 1.1.1 the plugin ignores read-backs that contradict its own successful writes (grace window `toggleGraceSeconds`) and escalates to "trust my writes" mode if the device persistently reports a bogus state. If you still see flapping on an older version, update — this is fixed.

**Will it work with EcoFlow, Bluetti, or other brands?**
No — this plugin implements the Pecron protocol only. (Using MagicMirror² instead of Homebridge? See [fbthpg/MMM-Pecron](https://github.com/fbthpg/MMM-Pecron) for a monitor module in the same family.)

## Credits

- API contract, region endpoints, and firmware quirks documented with help from [jsight/unofficial-pecron-api](https://github.com/jsight/unofficial-pecron-api), [attractify-logan/pecron-monitor](https://github.com/attractify-logan/pecron-monitor), and the Pecron community.

Not affiliated with or endorsed by Pecron. "Pecron" is a trademark of its respective owner; referenced only to identify compatibility.

## License

MIT — see [LICENSE](LICENSE).