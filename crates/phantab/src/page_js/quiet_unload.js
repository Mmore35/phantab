() => {
  // Phantab's own reload of a rejected check's page (THREAT-MODEL SR-102) asks no "Leave site?": that box
  // opens on the computer, where Phantab leaves every dialog to the owner, and holds the page until someone
  // there answers. `open` drops the window's handlers and the page's frames with theirs; a listener added
  // here could not, since Chrome runs a window's `beforeunload` listeners in the order they were added. It
  // empties the page, so it runs only when the reload follows at once.
  document.open();
  return true;
}