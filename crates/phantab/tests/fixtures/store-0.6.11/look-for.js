// What the bridge's `lookFor` op reads on a page handed to its owner with no debugger attached, for a
// hand-off's wake (`browser_show {wakeOn}`, THREAT-MODEL SR-94): whether each phrase the agent declared
// shows on the page now, as one boolean per phrase, and which document that was. No page text leaves.
//
// It reads nothing off the origin the hand-off was armed on: `location.origin` is compared first, and a
// page anywhere else answers only `{ onOrigin: false }`.
//
// On the origin it reads the text a person reads, not the text a person types: the main document's own
// text nodes, skipping whole subtrees of form controls (an input's value is never a text node; a
// textarea's, an option's and a button's are), anything editable (contenteditable, or the whole page in
// designMode), anything a widget role makes a control (a textbox, a listbox's options, an on-screen
// keyboard's keys), templates, scripts and styles, embedded documents, and anything hidden or not
// rendered. Text nodes are joined with a space, so separate keys never spell a word. Shadow roots and
// frames are not read.
//
// `complete` says whether a phrase it did not find is known to be absent: only when the document has
// finished loading, has a body that is read, and was read whole. A page still loading, with no body, in
// designMode or cut short by the size limit answers `complete: false`, and the service takes its misses
// as unknown, never as proof that a phrase is gone. A phrase it did find is found either way.
//
// Plain JavaScript, not TypeScript: the service's tests run this same text in a page (tests/common/
// cdp_extension.rs), and `chrome.scripting.executeScript` serialises the function on its own, so it must
// close over nothing. It runs in the main frame only, in the extension's isolated world, with the origin
// and phrases as its arguments. Nothing here writes to the page.
export const lookFor = (origin, phrases) => {
    if (location.origin !== origin)
        return { onOrigin: false };
    const nav = performance.getEntriesByType('navigation')[0];
    const out = { onOrigin: true, doc: performance.timeOrigin, at: performance.timeOrigin + performance.now(), via: nav ? nav.type : 'navigate' };
    const norm = t => String(t).replace(/\s+/g, ' ').trim().toLowerCase();
    const none = () => ({ ...out, complete: false, hits: phrases.map(() => false) });
    if (!document.body || document.designMode === 'on')
        return none();
    const tags = new Set(['INPUT', 'TEXTAREA', 'SELECT', 'OPTION', 'OPTGROUP', 'DATALIST', 'BUTTON', 'OUTPUT', 'TEMPLATE', 'SCRIPT', 'STYLE', 'NOSCRIPT', 'SVG', 'MATH', 'CANVAS', 'IFRAME', 'FRAME', 'FRAMESET', 'OBJECT', 'EMBED', 'PORTAL', 'SLOT']);
    const roles = new Set(['textbox', 'searchbox', 'combobox', 'listbox', 'option', 'spinbutton', 'button', 'menu', 'menubar', 'menuitem', 'menuitemcheckbox', 'menuitemradio', 'slider', 'switch', 'checkbox', 'radio', 'tab', 'gridcell', 'treeitem']);
    const shown = e => {
        if (getComputedStyle(e).display === 'contents')
            return true;
        return e.checkVisibility({ opacityProperty: true, visibilityProperty: true });
    };
    const skip = e => {
        if (tags.has(e.tagName.toUpperCase()) || e.isContentEditable)
            return true;
        const role = (e.getAttribute('role') || '').trim().toLowerCase().split(/\s+/)[0];
        if (roles.has(role))
            return true;
        return e.hidden || e.inert || e.getAttribute('aria-hidden') === 'true' || !shown(e);
    };
    // A page larger than this is not read whole: what was read still counts, and its misses are unknown.
    const LIMIT = 2000000;
    const parts = [];
    let length = 0;
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
        acceptNode: n => (n.nodeType === Node.TEXT_NODE ? NodeFilter.FILTER_ACCEPT : skip(n) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_SKIP),
    });
    if (skip(document.body))
        return none();
    let n = walker.nextNode();
    for (; n && length < LIMIT; n = walker.nextNode()) {
        parts.push(n.data);
        length += n.data.length + 1;
    }
    const text = norm(parts.join(' '));
    const complete = !n && document.readyState === 'complete';
    return { ...out, complete, hits: phrases.map(p => text.includes(norm(p))) };
};
