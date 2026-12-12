// The page phantab opens, in a hidden window, to reload the bridge when Chrome runs older bridge code than
// its files (`staleBridge`, crates/phantab/src/engine/reload.rs). Chrome can keep an old worker across its
// own restarts, and only a reload makes it read the files an update installed. Any bridge version can be
// sent here, as it is a page of the files on disk, opened with the `createWindow` op every bridge has.
//
// Plain JavaScript, a module loaded by reload.html (an extension page runs no inline script). The hash is
// the window's token: as the title, it lets the service confirm the window it hid. The reload waits a
// moment, so the service hears the window was made and the token is seen first; it closes this page and
// its window.
const token = location.hash.slice(1);
if (/^PHANTAB-[0-9a-f-]{36}$/.test(token)) document.title = token;
setTimeout(() => chrome.runtime.reload(), 1000);
