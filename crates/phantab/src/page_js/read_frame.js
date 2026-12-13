(values,textFrom,skip,pad,bind)=>{
  const roots=[document];
  // phantab: through the prototypes, never a document's or a form's own properties, which markup such as <img name=body> or <img name=querySelectorAll> shadows, nor a <form role=button>'s, which its fields shadow.
  const get=(p,k)=>Object.getOwnPropertyDescriptor(p,k).get,shadowOf=get(Element.prototype,'shadowRoot'),tagOf=get(Element.prototype,'tagName'),idOf=get(Element.prototype,'id'),attr=Element.prototype.getAttribute,rects=Element.prototype.getClientRects,doc=k=>get(Document.prototype,k).call(document);
  const qsa=(r,s)=>(r instanceof Document?Document.prototype:DocumentFragment.prototype).querySelectorAll.call(r,s),inner=el=>el instanceof HTMLElement?get(HTMLElement.prototype,'innerText').call(el):undefined;
  for(let i=0;i<roots.length&&i<500;i++)for(const el of qsa(roots[i],'*')){const s=shadowOf.call(el);if(s)roots.push(s);}
  // phantab: a text field's value, asked for only at parity (THREAT-MODEL R8): never a password's, nor a field the page marks as a password, card or code, nor any field of a form that holds a card, a code, a new password or two passwords, nor one whose name or id has a secret's word in it. Read through the prototypes, and cut at 200.
  // phantab: a name hides its field by its words, not by letters anywhere in it. An airline's passengerName and passportNumber, a businessName (it holds "ssn"), a secretary and a bypassRoute are a form's ordinary fields; userPassword, user_pass, passconf, motdepasse, otpCode, OTPcode, client_secret, cardNumber, card_numero, cc-number, cvv2 and ssn are not. Three tests, and a name any of them marks is hidden. STEM: letters no ordinary word holds, wherever they are in the name. "pass", wherever it is, unless the word of the name it sits in is an ordinary one: the name is cut into words first (as for WORD), so passAgain, passEdit, lobbyPass and telecomPass keep their "pass" and are hidden, where the letters across two words would spell passage, passed, bypass and compass. An ordinary word is a whole one (PLAIN: passage, passed, passing, bypass, compass), never a stem, so one lower-case word such as passagain, passedit or motdepassedeux is hidden; only passenger and passport (LONG) count inside a longer lower-case word (passengername, epassport), since "pass" and a word after it spell neither in a secret's name. A name is hidden unless it is known to be ordinary, never the other way round, and a "pass" that a cut would split (PAss) hides too. WORD: otp, ssn, secret and cc sit inside ordinary words (footprint, businessname, secretary, accNumber), so they count at a word's edge, the name cut at case changes and at anything that is not a letter. A run of capitals is cut both ways (OTPcode is OTP code and OT Pcode) and either cut hides.
  const SECRET=/(^|\s)(cc-[\w-]*|one-time-code|new-password|current-password)(\s|$)/i,STEM=/passwor|passwd|passcode|passphrase|pwd|cvv|cvc|card.?num/,LONG=/passengers?|passports?/g,PLAIN=/^(passages?|passive|passion|passing|passed|passthrough|bypass|compass)$/,WORD=/^t?otp|otp$|otp(code|token|pin|key|val|input|field|num|sms)|^ssn|ssn$|ssn(field|last|digit|input|val|code|text|box)|secret(?!ar)|^(card|cc)(no|nr)$|^ccnum/,TEXTUAL=['text','search','email','url','tel','number','date','datetime-local','month','week','time'];
  const cut=(s,run)=>s.replace(/([a-z\d])([A-Z])/g,'$1 $2').replace(run,'$1 $2').toLowerCase().split(/[^a-z]+/).filter(Boolean);
  const passes=s=>s.split('pass').length-1;
  const named=s=>{const low=s.toLowerCase();return STEM.test(low)||[cut(s,/([A-Z]+)([A-Z][a-z])/g),cut(s,/([A-Z]{2,})([a-z])/g)].some(w=>passes(w.join(' '))<passes(low)||w.some((x,i)=>(/pass/.test(x.replace(LONG,''))&&!PLAIN.test(x))||WORD.test(x)||(/^(card|cc)$/.test(x)&&/^(num|no$|nr$)/.test(w[i+1]||''))));};
  const secretForm=f=>!!f&&(!!Element.prototype.querySelector.call(f,'input[autocomplete*="cc-"],input[autocomplete*="new-password"],input[autocomplete*="one-time-code"]')||Element.prototype.querySelectorAll.call(f,'input[type=password]').length>=2);
  const shown=el=>{const input=el instanceof HTMLInputElement,proto=input?HTMLInputElement.prototype:el instanceof HTMLTextAreaElement?HTMLTextAreaElement.prototype:null;if(!proto||(input&&!TEXTUAL.includes(get(proto,'type').call(el))))return {};if(SECRET.test(attr.call(el,'autocomplete')||'')||named(attr.call(el,'name')||'')||named(idOf.call(el)||'')||secretForm(get(proto,'form').call(el)))return {};const v=get(proto,'value').call(el);return v?{value:v.slice(0,200)}:{};};
  const text=[inner(doc('body'))||''],found=[];
  roots.forEach((root,i)=>{
    if(i)for(const child of root.children)if(rects.call(child).length&&!['STYLE','SCRIPT','LINK','SLOT'].includes(tagOf.call(child))&&inner(child))text.push(inner(child));
    for(const el of qsa(root,'a,button,input,select,textarea,[role="button"],[role="link"],[role="combobox"],[role="option"],[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"]')){
      const box=rects.call(el)[0];if(box)found.push({el,box,inShadow:i>0});
    }
  });
  // phantab: reading on (browser_snapshot's textFrom and elementsFrom). Past 180 the order is every control, then every link; skip is how many of each to pass over, and textFrom where the text goes on. Both lists and the whole text are counted, so the caller can say what is left.
  const isLink=f=>tagOf.call(f.el).toLowerCase()==='a',controls=found.filter(f=>!isLink(f)),links=found.filter(isLink),from=n=>Number.isInteger(n)&&n>0?n:0;
  const kept=Array.isArray(skip)?[...controls.slice(from(skip[0])),...links.slice(from(skip[1]))].slice(0,180):found.length>180?[...controls,...links].slice(0,180):found;
  const elements=kept.map(({el,box,inShadow})=>{
    const x=Math.round(box.x+box.width/2),y=Math.round(box.y+box.height/2);
    const tag=tagOf.call(el);
    return {tag:tag.toLowerCase(),id:idOf.call(el)||undefined,name:attr.call(el,'name')||undefined,type:attr.call(el,'type')||undefined,text:((tag==='TEXTAREA'?'':inner(el))||attr.call(el,'aria-label')||attr.call(el,'placeholder')||'').slice(0,160),href:tag==='A'?el.href:undefined,...(el instanceof HTMLInputElement&&get(HTMLInputElement.prototype,'checked').call(el)?{checked:true}:{}),...(el instanceof HTMLSelectElement?{selected:Array.prototype.map.call(get(HTMLSelectElement.prototype,'selectedOptions').call(el),o=>get(HTMLOptionElement.prototype,'label').call(o)).join(', ')}:{}),...(values===true?shown(el):{}),x,y,...(inShadow?{inShadow:true}:{}),...(x<0||y<0||x>=innerWidth||y>=innerHeight?{offscreen:true}:{})};
  });
  // phantab: a follow snapshot (browser_snapshot follow true) binds each control it answers to the element itself, under bind, its token, for browser_act's follow (follow.js). Bound in this isolated world, which the page cannot see and which ends with its document: the last 8 tokens, each control by its place in elements. A control's identity is its whole fingerprint (never the 160 characters shown): its visible label, and apart from it what it does, a button-like input's caption (its value; never a text field's) and its aria-label and aria-labelledby names; its state (disabled, checked, pressed, selected, expanded); and its items, whose whole text must not change. A control with look-alikes (the same tag, type, label and caption) has as its item the largest element around it that holds none of them, so of three "Book" buttons each one's item is its own row, however deep the button sits in it; one with a look-alike in its own parent has no item, so it is bound as ambiguous and never followed. A one-off control's items are the elements around it that read as an item (a list item, row, article, section, fieldset, form, dialog, or one of several siblings of one class) and have text besides the control's own, from the nearest out to the first that reads as a record (a list item, row, article, or one of several siblings of one class), else to the first section or dialog, else the nearest alone: so a generic form inside a booking holds the booking too, and the booking's change or the form's move to another stops it, while a banner outside the booking leaves it alone and no page-wide text is bound. With none, the whole body. Each item's text is read once per snapshot.
  if(typeof bind==='string'){
    const up=get(Node.prototype,'parentNode'),hostOf=get(ShadowRoot.prototype,'host'),rootOf=Node.prototype.getRootNode,top=get(Document.prototype,'documentElement').call(document),matches=Element.prototype.matches;
    const parent=n=>{const p=up.call(n);return p instanceof ShadowRoot?hostOf.call(p):p;};
    const label=el=>(tagOf.call(el)==='TEXTAREA'?'':inner(el))||attr.call(el,'aria-label')||attr.call(el,'placeholder')||'';
    const caption=el=>el instanceof HTMLInputElement&&['submit','button','reset','image'].includes(get(HTMLInputElement.prototype,'type').call(el))?[get(HTMLInputElement.prototype,'value').call(el),attr.call(el,'alt')||'']:'';
    const aria=el=>{const ids=(attr.call(el,'aria-labelledby')||'').split(/\s+/).filter(Boolean),root=rootOf.call(el),byId=root instanceof Document?Document.prototype.getElementById:DocumentFragment.prototype.getElementById;return [attr.call(el,'aria-label'),...ids.map(i=>{const n=byId.call(root,i);return n?get(Node.prototype,'textContent').call(n):null;})];};
    const fp=el=>{const tag=tagOf.call(el);return JSON.stringify([tag,idOf.call(el)||'',attr.call(el,'name')||'',attr.call(el,'type')||'',label(el),caption(el),aria(el),tag==='A'?el.href:'',rootOf.call(el)!==document]);};
    const off=el=>matches.call(el,':disabled')||attr.call(el,'aria-disabled')==='true';
    const state=el=>JSON.stringify([matches.call(el,':disabled'),el instanceof HTMLInputElement&&get(HTMLInputElement.prototype,'checked').call(el),...['aria-disabled','aria-checked','aria-pressed','aria-selected','aria-expanded'].map(k=>attr.call(el,k))]);
    const key=el=>JSON.stringify([tagOf.call(el),attr.call(el,'type')||'',label(el),caption(el)]);
    const itemText=n=>n instanceof HTMLElement?inner(n):get(Node.prototype,'textContent').call(n);
    const within=(item,el)=>{for(let n=parent(el);n;n=parent(n))if(n===item)return true;return false;};
    const texts=new Map(),textOf=n=>{if(!texts.has(n))texts.set(n,itemText(n));return texts.get(n);};
    const ITEM=['LI','TR','ARTICLE','SECTION','FIELDSET','FORM','DIALOG','DETAILS'],ROLE=['row','listitem','article','region','group','dialog','form'];
    const kin=n=>{const cls=attr.call(n,'class'),p=up.call(n);if(!cls||!p)return false;for(const c of get(p instanceof Element?Element.prototype:DocumentFragment.prototype,'children').call(p))if(c!==n&&tagOf.call(c)===tagOf.call(n)&&attr.call(c,'class')===cls)return true;return false;};
    const itemish=n=>ITEM.includes(tagOf.call(n))||ROLE.includes(attr.call(n,'role'))||kin(n);
    const record=n=>['LI','TR','ARTICLE'].includes(tagOf.call(n))||['row','listitem','article'].includes(attr.call(n,'role'))||kin(n),part=n=>['SECTION','DIALOG','DETAILS'].includes(tagOf.call(n))||['region','dialog'].includes(attr.call(n,'role'));
    const body=doc('body');
    const local=el=>{const own=label(el).trim(),seen=[];for(let n=parent(el);n&&n!==body&&n!==top;n=parent(n))if(itemish(n)&&(textOf(n)||'').trim()!==own)seen.push(n);if(!seen.length)return [body];let end=seen.findIndex(record);if(end<0)end=seen.findIndex(part);return seen.slice(0,end<0?1:end+1);};
    const groups=new Map();for(const f of found){const k=key(f.el);if(!groups.has(k))groups.set(k,[]);groups.get(k).push(f.el);}
    const counts=new Map();
    const countsOf=k=>{if(counts.has(k))return counts.get(k);const c=new Map();for(const t of groups.get(k))for(let n=parent(t);n&&n!==top;n=parent(n))c.set(n,(c.get(n)||0)+1);counts.set(k,c);return c;};
    const entries=kept.map(({el})=>{
      const k=key(el);let item=null;
      if(groups.get(k).length<2)return {el,fp:fp(el),state:state(el),items:local(el).map(n=>({n,text:textOf(n)}))};
      const c=countsOf(k);for(let n=parent(el);n&&n!==top&&(c.get(n)||0)<2;n=parent(n))item=n;
      if(!item||!within(item,el))return {el,why:'ambiguous'};
      return {el,fp:fp(el),state:state(el),items:[{n:item,text:textOf(item)}]};
    });
    const R=globalThis.__phantabFollow||(globalThis.__phantabFollow={tokens:new Map()});
    Object.assign(R,{fp,state,off,itemText,within});
    R.tokens.delete(bind);R.tokens.set(bind,entries);
    while(R.tokens.size>8)R.tokens.delete(R.tokens.keys().next().value);
  }
  // phantab: the part is 18,000 units from textFrom, with pad units more at each end. phantab takes a password or code the site showed back out of the text (SR-45) before it cuts the text to the part, and it finds one that lies across the cut only whole. The part never starts or ends on half a character (one unit of a pair), and textAt says where it starts.
  const whole=text.join('\n'),at=from(textFrom),more=from(pad);let textAt=Math.max(0,at-more),part=whole.slice(textAt,at+18000+more);
  if(textAt>0&&/^[\uDC00-\uDFFF]/.test(part)&&/[\uD800-\uDBFF]/.test(whole[textAt-1])){part=part.slice(1);textAt++;}
  if(/[\uD800-\uDBFF]$/.test(part))part=part.slice(0,-1);
  return {title:doc('title'),text:part,textAt,textLength:whole.length,elements,omitted:found.length-kept.length,controls:controls.length,links:links.length,view:[innerWidth,innerHeight],shadowRoots:roots.length-1};
}