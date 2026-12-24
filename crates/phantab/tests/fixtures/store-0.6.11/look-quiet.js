// What the bridge's `lookQuiet` op reads on a page handed to its owner with no debugger attached
// (THREAT-MODEL SR-69): the main frame's `VERIFY_STATE` (crates/phantab/src/page_js/verify_state.js) and
// each frame element's source and whether it shows (`CHALLENGE_SHOWS`, crates/phantab/src/signin/
// pipeline.rs), so the service's hand-off watcher sees the check end as it does through the debugger.
//
// Plain JavaScript, not TypeScript: the service's tests run this same text in a page (tests/common/
// cdp_extension.rs), and `chrome.scripting.executeScript` serialises the function on its own, so it must
// close over nothing. It runs in the main frame only, in the extension's isolated world. SR-68: no
// script goes to a challenge frame, so frames are read from their elements in this document, never
// entered. Nothing here writes to the page.
export const lookQuiet = () => {
    const fields = [...document.querySelectorAll('textarea[name="g-recaptcha-response"],textarea[name="h-captcha-response"],input[name="cf-turnstile-response"]')];
    const seen = e => { const b = e.getBoundingClientRect(); if (!(b.width > 0 && b.height > 0))
        return false; const c = getComputedStyle(e); return c.visibility !== 'hidden' && c.display !== 'none'; };
    const usable = [...document.querySelectorAll('a[href],button,select,textarea,input:not([type="hidden"]),[contenteditable="true"]')]
        .filter(e => !fields.includes(e) && !e.disabled && seen(e)).length;
    // A title only a check page has is a wall title: Cloudflare's own two and the words that ask whether
    // you are human, each as the whole title ("Are you a robot?"), read by its letters and digits in any
    // script, so a title that goes on in Japanese is a longer one. Words an ordinary page's title holds
    // too make a loose title: Google's "Security Checkup", a shop's "One more step to your order", and the
    // human words inside a longer title, as a post named "Are you a robot? Introducing…" has them. A loose
    // title is a check only with a sign of one beside it (engine::verify::classify). captchaMark is one: a
    // shown element with "captcha" in its id, class or name (captcha_image, nocaptcha), or a shown picture
    // with it in its address (/captcha.php) inside a form that has a field to type into, which asks for
    // what the picture shows, or, in no form, within three parents of a field in no form (a page that
    // sends the answer by script). A picture anywhere else is an illustration: a post about captchas
    // shows them, named for what they are (turkey_captcha.png). "recaptcha" as a word of a name is not counted
    // (grecaptcha-badge, g-recaptcha, googleRecaptcha; secure_captcha still is): Google's badge and its
    // terms line are on every page of a site that scores its visitors unseen, and ask nothing of a person.
    // When that reCAPTCHA does ask, its picture challenge shows in a frame of its own (/recaptcha/…/bframe),
    // which waits hidden until then and is no frame the engine counts (signin::challenge_frame): shown, it
    // is a mark too, read from its element here and never entered. typing is a shown field to type into,
    // which a page that only waits, or asks for a slide or a press, has none of.
    const wallTitle = /^\s*just a moment[^\p{L}\p{N}]*$|^\s*attention required[^\p{L}\p{N}]*\|\s*cloudflare\s*$|^[^\p{L}\p{N}]*(are you (a )?(human|robot)|verify(ing)? you are (a )?human)[^\p{L}\p{N}]*$/iu.test(document.title);
    const looseTitle = !wallTitle && /just a moment|attention required|security check|one more step|are you (a )?(human|robot)|verify(ing)? you are (a )?human/i.test(document.title);
    const typed = (root, loose) => [...root.querySelectorAll('input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]):not([type="submit"]):not([type="button"]):not([type="image"]):not([type="reset"]):not([type="range"]):not([type="file"]):not([type="color"]),textarea,[contenteditable="true"]')].some(e => !fields.includes(e) && !e.disabled && seen(e) && !(loose && e.closest('form')));
    const typing = looseTitle && typed(document);
    const asked = e => { const form = e.closest('form'); if (form)
        return typed(form); for (let p = e.parentElement, i = 0; p && p !== document.body && i < 3; p = p.parentElement, i++)
        if (typed(p, true))
            return true; return false; };
    const named = e => [e.id, e.getAttribute('class'), e.getAttribute('name'), e.tagName === 'IMG' && asked(e) ? e.getAttribute('src') : ''].join(' ').replace(/([a-z])([A-Z])/g, '$1 $2').replace(/(?<![a-z])g?re[-_ ]?captcha/gi, ' ');
    const asks = e => { const b = e.getBoundingClientRect(); return seen(e) && b.bottom + scrollY > 0 && b.right + scrollX > 0; };
    const captchaMark = looseTitle && ([...document.querySelectorAll('[id*="captcha" i],[class*="captcha" i],[name*="captcha" i],img[src*="captcha" i]')].some(e => seen(e) && /captcha/i.test(named(e))) || [...document.querySelectorAll('iframe[src*="/recaptcha/"][src*="/bframe"]')].some(asks));
    // CHALLENGE_SHOWS: laid out at least 10 px square, not hidden, and on screen or a scroll away from it.
    const shows = e => {
        const b = e.getBoundingClientRect(), d = document, se = d.scrollingElement, cs = n => getComputedStyle(n);
        const up = n => n.assignedSlot || n.parentElement || n.parentNode?.host;
        const back = (s, r, rev) => r <= 0 ? 0 : s < 0 ? r + s : s > 0 ? s : rev ? r : 0;
        const flex = (c, v) => /flex/.test(c.display) && c.flexDirection === v, can = v => /auto|scroll|overlay/.test(v);
        let x = 0, y = 0, fixed = cs(e).position === 'fixed';
        for (let p = up(e); p && !fixed; p = up(p)) {
            const c = cs(p);
            if (p !== se) {
                if (can(c.overflowX))
                    x += back(p.scrollLeft, p.scrollWidth - p.clientWidth, (c.direction === 'rtl') !== flex(c, 'row-reverse'));
                if (can(c.overflowY))
                    y += back(p.scrollTop, p.scrollHeight - p.clientHeight, flex(c, 'column-reverse'));
            }
            fixed = c.position === 'fixed';
        }
        if (!fixed && se) {
            x += back(se.scrollLeft, se.scrollWidth - se.clientWidth, [d.documentElement, d.body].some(n => n && cs(n).direction === 'rtl'));
            y += back(se.scrollTop, se.scrollHeight - se.clientHeight, false);
        }
        return b.width >= 10 && b.height >= 10 && b.right + x > 0 && b.bottom + y > 0
            && e.checkVisibility({ opacityProperty: true, visibilityProperty: true });
    };
    // Frame elements in the document and its shadow roots, closed ones too (Turnstile's), at most 100.
    const frames = [];
    const walk = root => {
        for (const e of root.querySelectorAll('*')) {
            if (frames.length >= 100)
                return;
            if (e instanceof HTMLIFrameElement || e instanceof HTMLFrameElement)
                frames.push({ src: e.src, shows: shows(e) });
            let shadow = null;
            // The API throws on anything but an HTMLElement.
            try {
                shadow = e instanceof HTMLElement ? chrome.dom.openOrClosedShadowRoot(e) : null;
            }
            catch {
                shadow = null;
            }
            if (shadow)
                walk(shadow);
        }
    };
    walk(document);
    // A site's own "I am human" box, with no provider frame (Amazon's /checkpoint/continue, whose title is
    // just the site's name): 'wall' when nothing else in its form asks to be filled, ticked or not, since such
    // a page goes on only once the owner continues it; 'widget' in a form of fields until he ticks it.
    let humanCheck = null;
    try {
        const flat = t => String(t ?? '').replace(/\s+/g, ' ').trim();
        const says = /\b(i am|i.m) (a )?human\b|\b(i am|i.m) not a (ro)?bot\b/i;
        const boxes = [...document.querySelectorAll('input[type="checkbox"],[role="checkbox"]')];
        // How many boxes each element holds, counted once per read: in a list of a thousand row boxes, every
        // box searching the whole list again would outrun the 300 ms a call's read has (engine::verify).
        const held = new Map();
        for (const b of boxes)
            for (let p = b.parentElement; p; p = p.parentElement)
                held.set(p, (held.get(p) || 0) + 1);
        const words = e => {
            const out = [e.getAttribute('aria-label'), ...(e.labels ? [...e.labels].map(l => l.innerText) : [])];
            for (const id of (e.getAttribute('aria-labelledby') || '').split(/\s+/))
                if (id)
                    out.push(document.getElementById(id)?.innerText);
            if (e.getAttribute('role') === 'checkbox')
                out.push(e.innerText);
            // Text set beside the box, as in <div><input type=checkbox> I am human</div>: its near ancestors while short
            // and holding no other box, so a newsletter box beside a human one does not take its words.
            for (let p = e.parentElement, i = 0; p && i < 3; p = p.parentElement, i++) {
                if (held.get(p) > 1)
                    break;
                // innerText lays text out, so it is read only where the plain text names a human or a bot at all.
                if (!/human|bot/i.test(p.textContent))
                    continue;
                const t = flat(p.innerText);
                if (t.length > 80)
                    break;
                out.push(t);
            }
            return out.map(flat);
        };
        const entry = 'input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]):not([type="submit"]):not([type="button"]):not([type="image"]):not([type="reset"]),textarea,select';
        for (const e of boxes) {
            if (!(seen(e) || (e.labels && [...e.labels].some(seen))))
                continue;
            if (!words(e).some(t => says.test(t)))
                continue;
            const form = e.form || e.closest('form');
            const others = form ? [...form.querySelectorAll(entry)].filter(f => f !== e && seen(f)).length : 0;
            if (others === 0) {
                humanCheck = 'wall';
                break;
            }
            const ticked = e instanceof HTMLInputElement ? e.checked : e.getAttribute('aria-checked') === 'true';
            if (!ticked)
                humanCheck = 'widget';
        }
    }
    catch {
        humanCheck = null;
    }
    return { wallTitle, looseTitle, captchaMark, typing, fields: { total: fields.length, empty: fields.filter(f => f.value.length === 0).length }, usable, frames, humanCheck };
};
