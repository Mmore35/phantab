# Phantab Live on another device

When a page hits a verification check, Phantab pops it up on the computer for the owner (README
§ When a site asks if you're human). With a remote view set up, the agent also gets a link to the check that works from the owner's
phone or another computer. The owner does the check there; Phantab only relays their own taps, drags and
keys to the page. It never solves the check itself.

The remote view is off unless the runtime config turns it on.

## One address for every device

Phantab Live has one address on your private network, `/view` on the host you set up
[below](#setup-with-tailscale). What needs you opens at the top, ready to use, and goes away when it is done.
The agents' pages move underneath. Both change by themselves, and there is no second page. See the [phone view](images/live-phone.png) and the
[computer view](images/live-desktop.png), both with example data.

1. On the computer run `phantab watch --phone`. It prints a link that works for an hour, or until you run it again.
2. Open the link on every phone and computer you use, this one too, and bookmark the page. Each browser stays
   connected: 30 days from its last use, also across service restarts. Clearing its cookies takes a new link.
   Agents share this computer's Chrome, so Phantab keeps their pages off Live's address. It cannot do that for
   agents of another computer: there, connect a browser they do not use.
3. A request opens by itself at the top: do it there and press **Done**, or **Skip** a check. Others wait in
   rows under it; tap one to do it first. A page that is open in Chrome on the computer comes to the phone by
   itself when you open Live. Tap a text field to type in it. Once you have signed in there, the page hands itself back
   after a few seconds, unless you touch it. Tap an agent's page to watch it larger and **Take control** to
   use it yourself. A passkey is approved on the computer.

Up to eight browsers stay connected; a ninth replaces the one unused longest. A connected browser sees
what the agents see and can control what waits for you, so when a device is lost run
`phantab watch --forget-phones` on the computer. It disconnects every device and ends the link.

`phantab watch` opens this address in Chrome on the computer itself and connects that Chrome, when the address
is `http://` and answers from there. Otherwise it opens a page of the computer's own, which holds its
key in memory only: that one ends with the tab, a reload, the service or after eight hours.

Leave the page open as long as you like. A lost connection keeps the last pictures, and the page comes back by
itself: after a network change, a restart of the service or of the computer, and with the new version after an
update. The service runs whenever Chrome is open or an agent works. A page nobody can see, in a background tab or on
a locked phone, asks nothing and gets no pictures until you look at it again. One in sight with
nothing to show asks about six times a minute, and still shows a request within a second.

How smooth they move from
outside depends on the route: when `tailscale ping <phone>` answers `via DERP`, Tailscale relays the
traffic instead of connecting the two devices directly, and that is slower.

## Move an old HTTP bookmark to HTTPS

Only for a change to an HTTPS address of your own. Use this only on a trusted, encrypted private network.
The first HTTP hop cannot authenticate its destination on its own.

1. Provision a private HTTPS proxy with a valid certificate for a dedicated name.
   Stop the old HTTP forwarding rule **before** reusing its backend port for Live.
2. Replace the old `remoteViewer` setting with this example, substituting the
   actual HTTPS name, old bookmark origin and owner identity. Use canonical origins
   without paths, default ports, credentials, queries or fragments.

   ```json
   "remoteViewer": {
     "listen": "127.0.0.1:8491",
     "publicBaseUrl": "https://mypc.example.ts.net",
     "trustedIdentity": { "header": "Tailscale-User-Login", "equals": "<owner's tailnet login>" },
     "legacyBookmark": {
       "listen": "127.0.0.1:8492",
       "publicBaseUrl": "http://mypc:8490"
     }
   }
   ```

3. Restart Phantab and check that `browser_status` reports the HTTPS URL, listening
   and identity checked. An invalid address or either port failing to bind disables both.
4. Forward private HTTPS on port 443 to `http://127.0.0.1:8491` and private HTTP
   port 8490 to **`http://127.0.0.1:8492`**. Preserve Host, Origin and the complete
   request path on each route. Both proxies must replace any supplied identity header
   with the authenticated login. Never point HTTP at the HTTPS backend.
5. From an owner device, `curl -i http://mypc:8490/view` should return 302 with
   `Location: https://mypc.example.ts.net/view` and no cookie. Test the identity header
   on both routes (expect 302 on the old one). Open the old bookmark, verify the HTTPS
   address and connect each browser as above. Subsequent opens go straight to Live.

Only exact `GET /view` redirects. No query, API or connect request is forwarded.
The browser carries an old `#token` to the HTTPS page, which clears it and opens only
that handoff. Newly issued links already use HTTPS. To retire the redirect, remove the
old proxy rule and `legacyBookmark`, then restart. Keep the HTTPS route; connected browsers stay connected.

## Links to one check

The loopback listener serves Live and its restricted actions. It rejects RPC,
health and bridge requests. The exact host, any supplied Origin and configured identity
must match. A link to one check works in a browser that is not connected. It opens the same page
with that check and nothing else.

A link is `http://<host>:<port>/view#<token>`. The token is in the fragment, so no proxy or log sees it, and
the page drops it from the address bar at once. It dies when the check ends, the owner declines it, 15
minutes pass, or the page closes. After 15 minutes Phantab also closes the page, if the agent opened it and
the check is not part of a form (README § One check or sign-in per site). The link is never written to disk
or shown in `status`.

## The live picture
The view streams the page as it changes (`POST /viewer` `stream`, THREAT-MODEL SR-101): Chrome's
screencast of the tab, about 30 pictures a second, and a sharp still of a check once it holds still.
Through Tailscale Serve the picture is as live as the route allows. A page the view cannot stream (an
isolated page, or an extension older than the service) is polled one picture after another instead;
one whose stream did not start this time is polled and streams again 10 seconds later.
At most 4 views stream one page at once: a fifth ends the oldest, which starts again if it is still open.

## When the site says no
A site can swap its check for an error like "Couldn't verify your browser" with a "Try again" button.
While the link is open, whether you are on it or at the computer, Phantab sees that and sets the check
up again itself: the view says "That didn't go through. Setting it up again…", and 2 seconds later
Phantab reloads the page, so a fresh check is there on the same link. Phantab never presses the site's
button; you can, and then it waits for the check to come back. It does this 3 times. The fourth time the
site says no, the view ends, and the agent asks you in chat before trying again (THREAT-MODEL SR-102).
An error the check shows inside its own frame is yours to answer there, as before.

A reload empties a form you or the agent typed into. When the check is gone after one, the agent is told
to look at the page and fill the form again. Phantab empties the page just before the reload, so the
page asks no "Leave site?", which would wait for an answer at the computer. Phantab does not reload a
page that a form brought, which would send the form again, nor one that you or the agent had already
reloaded, since Chrome then no longer says whether a form brought it, nor one where the check is already
solved: there the view ends as it did before.

## Waking the agent
The owner may solve the check long after the agent's turn has ended, and a solved check expires in about
two minutes. So with the link the agent gets a `wake` command (`verification.wake`,
`"<phantab>" check-wait <token>`): it starts it as a background command before it ends its turn, the
command exits the moment the check ends, and the agent's harness wakes the agent. The wake token only
reads the check's state and opens no view (THREAT-MODEL SR-72).

`verification.state: "expired"` means nobody answered in 15 minutes: tell the owner in chat what is
waiting, and open the site again only once they can answer.
`verification.state: "rejected"` means the site turned the check down 4 times, after 3 resets: tell the
owner in chat and ask before trying again. `"cleared"` means the hand-off ended. The site may have replaced the check with
an error. Take a fresh snapshot before continuing. If the site rejected verification, tell the owner
in chat and ask whether to try again. The old link stays closed. If a new check appears, the owner
can use its fresh link. An ordinary `browser_show` only shows the page on the computer.

An ordinary hand-off can be watched the same way, with no remote view: `browser_show {wakeOn}` gives a
`handoff-wait` command that exits once the page shows one of the agent's phrases as new (README §
Connect your agent, THREAT-MODEL SR-94). A `check-wait` token never answers a hand-off's watch, nor the
reverse.

## Setup with Tailscale
1. Add to `%LOCALAPPDATA%\phantab\config.json` (on a Mac,
   `~/Library/Application Support/phantab/config.json`):
   ```json
   "remoteViewer": {
     "listen": "127.0.0.1:8491",
     "publicBaseUrl": "http://mypc:8490",
     "trustedIdentity": { "header": "Tailscale-User-Login", "equals": "<owner's tailnet login>" }
   }
   ```
   `publicBaseUrl` is the address the owner's devices use, with no path. Use the short MagicDNS name
   *or* the full `*.ts.net` name, not both: the `Host` check is exact, and Tailscale Serve forwards the
   `Host` the device sent.
2. Forward the tailnet port to the listener:
   `tailscale serve --bg --http=8490 http://127.0.0.1:8491`
3. Restart the service (restart the agent clients, or stop the `phantab` service process).
4. Check: the MCP `browser_status` result has `remoteViewer: {listening: true, url, identityChecked:
   true}`. A bad config shows `listening: false` with the reason, and the rest of Phantab runs as usual.
5. Run `phantab watch --phone` and open its link on the phone.

Tailscale encrypts the route, so `http://` is private here; never serve it on an ordinary network that way.
Over HTTP the device cookie has no `Secure` flag, and a browser sends it to every port of that host name:
run no service you do not trust on the same name. The cookie alone opens nothing, because the proxy must
also name the owner. To use HTTPS instead, turn on certificates for the tailnet, serve with `--https=443`
and set `publicBaseUrl` to that `https://` address.

## Identity header
Tailscale Serve sets `Tailscale-User-Login` for a request from a tailnet user. Before trusting it, check
that Serve replaces a header the device itself sends: from another device,
`curl -H "Tailscale-User-Login: someone@example.test" http://mypc:8490/view` must still answer 200
(Serve put the real login in). A 403 means Serve passed the forged one through; fix the proxy before using it.

## Turning it off
Remove `remoteViewer` from the config and run `tailscale serve --http=8490 off`.
