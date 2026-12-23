// The page phantab opens, in a hidden window, to reload the bridge when Chrome runs older bridge code than
// its files (`staleBridge`, crates/phantab/src/engine/reload.rs). Chrome can keep an old worker across its
// own restarts, and only a reload makes it read the files an update installed. Any bridge version can be
// sent here, as it is a page of the files on disk, opened with the `createWindow` op every bridge has.
//
// Plain JavaScript, a module loaded by reload.html (an extension page runs no inline script). The hash is
// the window's token: as the title, it lets the service confirm the window it hid. The reload waits a
// moment, so the service hears the window was made and the token is seen first.
//
// The page closes its own window after asking for the reload. Left to the reload, Chrome (158, lane 4's
// `an_old_bridge_worker_is_reloaded_to_this_version_with_no_click`) shows the New Tab page in this tab and
// shows the window, on the owner's screen. The reload is asked for first, as a removal that went first
// could take the page, and the reload with it. The reload can still win (about one run in five in lane
// 4), so the service also keeps the window hidden and closes it once the new bridge connects
// (crates/phantab/src/engine/reload.rs).
const token = location.hash.slice(1);
if (/^PHANTAB-[0-9a-f-]{36}$/.test(token))
    document.title = token;
setTimeout(async () => {
    const { id } = await chrome.windows.getCurrent();
    chrome.runtime.reload();
    chrome.windows.remove(id).catch(() => { });
}, 1000);
export {};
