(el,op,a,b)=>{
  // phantab: act's select on a searchable combobox (engine::combobox). Every read goes through a prototype, never a page object's own property, which markup such as <img name=getElementById> or <input name=form> shadows. It answers fixed words, counts, the option names a refusal lists, and the field's own value, which only phantab typed.
  const get=(p,k)=>Object.getOwnPropertyDescriptor(p,k).get,E=Element.prototype,N=Node.prototype,D=Document.prototype,F=DocumentFragment.prototype,I=HTMLInputElement.prototype,B=HTMLButtonElement.prototype;
  const tagOf=get(E,'tagName'),attr=(e,k)=>E.getAttribute.call(e,k),rootOf=e=>N.getRootNode.call(e),connected=e=>get(N,'isConnected').call(e),up=e=>get(N,'parentElement').call(e),contains=(p,c)=>N.contains.call(p,c),inner=e=>e instanceof HTMLElement?get(HTMLElement.prototype,'innerText').call(e)||'':'',shown=e=>E.getClientRects.call(e).length>0,qsa=(r,s)=>[...(r instanceof Document?D:r instanceof DocumentFragment?F:E).querySelectorAll.call(r,s)],active=d=>get(D,'activeElement').call(d);
  const key=s=>String(s).normalize('NFC').replace(/\s+/g,' ').trim().toLowerCase(),role=e=>(attr(e,'role')||'').trim().toLowerCase();
  const name=o=>{const said=attr(o,'aria-label');return (said!==null&&said.trim()?said:inner(o)).replace(/\s+/g,' ').trim();};
  if(op==='count')return qsa(document,a).length;
  const doc=rootOf(el),value=()=>get(I,'value').call(el),focused=()=>connected(el)&&doc instanceof Document&&active(doc)===el;
  // The list the field names as its own (aria-controls, else aria-owns): exactly one role=listbox in its document, under an id no other element has. Never a list found by where it is or by being open.
  const owned=()=>{if(!(doc instanceof Document))return 'none';for(const k of ['aria-controls','aria-owns']){const ids=(attr(el,k)||'').trim().split(/\s+/).filter(Boolean),lists=[];for(const id of ids){const all=qsa(doc,'#'+CSS.escape(id));if(all.length>1)return 'many';const l=all[0];if(l&&role(l)==='listbox'&&!lists.includes(l))lists.push(l);}if(lists.length)return lists.length===1?lists[0]:'many';}return 'none';};
  const options=l=>qsa(l,'[role=option]').filter(o=>shown(o)&&attr(o,'aria-disabled')!=='true'&&!E.matches.call(o,':disabled'));
  const hits=(l,want)=>options(l).filter(o=>key(name(o))===want);
  // A link or a button that sends a form, as the option or in or around it: a click could leave or send the page.
  const sends=e=>{const t=tagOf.call(e);if(t==='A'||t==='AREA')return attr(e,'href')!==null;if(t==='INPUT'){const ty=get(I,'type').call(e);return ty==='submit'||ty==='image';}return t==='BUTTON'&&get(B,'type').call(e)==='submit'&&!!get(B,'form').call(e);};
  const submits=(o,l)=>{for(let e=o;e&&e!==l;e=up(e))if(sends(e))return true;return qsa(o,'a,area,input,button').some(sends);};
  if(op==='check'){
    if(tagOf.call(el)!=='INPUT'||role(el)!=='combobox')return 'not-combobox';
    if(!(doc instanceof Document))return 'shadow';
    const type=get(I,'type').call(el),ac=(attr(el,'autocomplete')||'').toLowerCase().split(/\s+/);
    if(type==='password'||ac.some(w=>w.startsWith('cc-')||['current-password','new-password','one-time-code'].includes(w)))return 'sensitive';
    if(type!=='text'&&type!=='search')return 'not-text';
    if(get(I,'disabled').call(el)||E.matches.call(el,':disabled')||attr(el,'aria-disabled')==='true')return 'disabled';
    if(get(I,'readOnly').call(el)||attr(el,'aria-readonly')==='true')return 'read-only';
    if(!shown(el))return 'hidden';
    return value()===''?null:'not-empty';
  }
  if(op==='focus')return focused();
  if(op==='blur'){if(focused())HTMLElement.prototype.blur.call(el);return null;}
  if(op==='value')return value();
  if(op==='state'){
    const l=owned(),expanded=attr(el,'aria-expanded')==='true';
    if(typeof l==='string')return {list:l,expanded,fp:JSON.stringify([l,expanded])};
    const os=options(l),names=os.map(name),want=key(a),hit=os.filter((o,i)=>key(names[i])===want),busy=attr(l,'aria-busy')==='true'||attr(el,'aria-busy')==='true';
    return {list:'owned',expanded,busy,count:os.length,hits:hit.length,submit:hit.some(o=>submits(o,l)),names:names.slice(0,50),fp:JSON.stringify([attr(l,'id'),names,busy,expanded])};
  }
  if(op==='option'){const l=owned();if(typeof l==='string')return null;const h=hits(l,key(a));return h.length===1?h[0]:null;}
  if(op==='recheck'){
    const l=owned();if(typeof l==='string')return 'list';
    if(!connected(b)||!contains(l,b))return 'stale';
    const h=hits(l,key(a));if(h.length!==1||h[0]!==b)return 'changed';
    if(submits(b,l))return 'submit';
    return focused()?null:'focus';
  }
  if(op==='point'){E.scrollIntoView.call(b,{block:'nearest'});const box=E.getBoundingClientRect.call(b);return [box.left+box.width/2,box.top+box.height/2];}
  if(op==='evidence'){
    // The part of the page that is this field's alone: up from the field while the parent holds no other field, no label or legend, and is not the form, fieldset or body. The label as a whole line there, once more than before the click, is the field showing the choice.
    const want=key(a),others='input:not([type=hidden]),select,textarea,[role=combobox],[contenteditable]:not([contenteditable=false])';
    let r=el;for(let p=up(r);p&&!['BODY','HTML','FORM','FIELDSET'].includes(tagOf.call(p))&&!qsa(p,'label,legend').length&&!qsa(p,others).some(x=>x!==el);p=up(p))r=p;
    const lines=e=>inner(e).split('\n').filter(s=>key(s)===want).length,l=owned();
    const count=lines(r)-(typeof l!=='string'&&contains(r,l)?lines(l):0);
    return {stale:!connected(el)||role(el)!=='combobox',empty:value()==='',count};
  }
  throw new Error('combobox: unknown op');
}