# phantab bridge

Local draft · Productivity · English · Requires the Phantab desktop service and a compatible agent.

## Store description

Let Claude Code, Codex or another compatible agent work in the Chrome profile you choose. Use your existing sign-ins to research a purchase, read a long article or check an order while you keep browsing.

Install Phantab on your computer first. Add the bridge to the same Chrome profile, then open Extension options. Check the connection, pick a sample request and paste it into your agent. The bridge alone does not include an AI assistant.

When an agent is working, the toolbar ghost shows PT. Click it to stop agent control. Disable the extension to disconnect that profile.

Only connect agents you trust. An agent can see page contents and act on signed-in sites. Information it reads may be sent to your chosen model provider. Review the privacy notice before connecting.

## Single purpose

Connect the local Phantab service to the user's chosen Chrome profile for agent-directed browsing.

## Permission explanations for review

- debugger lets the bridge inspect and operate pages for the local agent, including page snapshots and screenshots.
- tabs locates and tracks the tabs the agent works with, including URL and title.
- nativeMessaging connects Chrome to the installed dev.phantab.bridge host on this computer.
- alarms lets the worker resume after Chrome suspends it and finish handovers.
- storage keeps window identifiers and handover state across worker restarts.
- scripting checks page readiness and frames for agent tasks.
- Access to all URLs supports tasks on sites the user chooses, including cross-origin frames. The destinations are unknown at install time.

## Private review checklist

1. Confirm publisher identity, contact, distribution regions and developer account. Do not submit or publish without explicit approval.
2. Upload the draft ZIP privately only when authorized. Capture Google's public key and assigned ID. Save the public PEM outside the checkout and run `node onboarding/store.mjs --verify-id <assigned-id> <public.pem>` to check the key fingerprint and native host ID. Never supply a private key. Do not distribute this build with the current host if IDs differ. Bind a reviewed store-compatible build to the assigned ID, test the native host, profile verification, upgrade and rollback with both distribution paths, and update Setup to point to the verified listing. Do not broaden the allowed origins to arbitrary extensions.
3. Review the service command surface against current remote code rules, especially page evaluation, debugger access and developer tools. Do not claim compliance without that review. Verify the data disclosures against actual browser data, website content, browsing activity, authentication, communications and other sensitive data the agent may handle. Confirm retention, use and transfer disclosures with the publisher.
4. Use https://mmore35.github.io/phantab/ and https://mmore35.github.io/phantab/privacy.html for the homepage and privacy notice. Confirm support at https://github.com/Mmore35/phantab/issues and supply the publisher contact. Provide the compatible host download and supported OS instructions for review. Upload icon.png, screenshot.png and tile.png. Check the final screenshots against the store build.
5. Reviewer exercise with a clean Chrome profile and a test agent: install the matching desktop host, install the draft instead of the unpacked copy, open Extension options, verify the local connection, copy the connection test, confirm Example Domain, then stop the agent from the toolbar. No site account is needed for that test.
