() => {
  // Phantab's own reload of a rejected check's page (THREAT-MODEL SR-102) asks no "Leave site?": that box
  // opens on the computer, where Phantab leaves every dialog to the owner, and holds the page until someone
  // there answers. The page's own handlers are skipped for that one unload, and only right after this runs.
  const until = performance.now() + 2000;
  addEventListener('beforeunload', e => { if (performance.now() < until) e.stopImmediatePropagation(); }, { capture: true, once: true });
  return true;
}